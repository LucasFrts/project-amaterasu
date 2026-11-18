"""Computed liveness for the cockpit TUI.

Spec §5. Pure function, no I/O, no Textual import, no clock reads — `now` is
always a parameter, which is what keeps the tests (and every caller) honest.

The whole point of this module is one distinction: **stalled** (silent past
its per-phase threshold, with no verdict — it did not give up, it stopped)
vs **inactive** (silent because it finished, verdict present). Today those
two read identically on screen; that is the operator's actual problem. The
binding anti-goal is "never render a state that is a lie" — a dead agent
shown as "running" is worse than showing nothing, because it destroys the
trust that is the cockpit's entire reason to exist.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

from amaterasu.agent import config

Status = Literal["active", "thinking", "starting", "stalled", "inactive"]

# Seconds of silence tolerated per phase before an entity with no verdict
# reads as "stalled" rather than "active". Keyed off `config.PHASES` on
# purpose: a phase added there in the future with no matching entry here
# must fail LOUDLY (see test_every_phase_has_a_threshold) rather than
# silently defaulting to something plausible — a wrong default is exactly
# the kind of lie this module exists to prevent.
#
# `explore_bot` (180s) postdates the plan this brief was written from: it is
# a cheap wander-then-one-flow browser exploration loop that legitimately
# goes quiet between browser actions, so a short threshold would paint it
# "stalled" constantly.
PHASE_THRESHOLDS: dict[str, int] = {
    "recon": 180,
    "fingerprint": 60,
    "triage": 90,
    "battery": 120,
    "explore_bot": 180,
    "cve_analyst": 120,
    "hunt": 240,
    "auth_hunt": 240,
    "strix_exploit": 300,
    "validate": 180,
    "report": 120,
}

# Fallback for any phase token not in `PHASE_THRESHOLDS` (a malformed/None
# phase or a future non-canonical token that still reached this lookup). The
# lookup below is total by construction (`.get(..., DEFAULT_THRESHOLD)`), so an
# unknown token degrades to this ceiling instead of raising `KeyError` and
# poisoning an entity's status for the rest of the run. 300s matches
# `strix_exploit`/`config.SENIOR_TIMEOUT`.
#
# A senior consult no longer carries a "senior" pseudo-phase: its events are
# phase="hunt" with `detail.role == "senior"` (agent_id prefix `senior:`), so
# the per-phase lookup would hand it the 240s hunt threshold. `SENIOR_AGENT_PREFIX`
# + `SENIOR_THRESHOLD` below restore the 300s `SENIOR_TIMEOUT` wall for the
# senior AGENT entity (EntityState carries no role field, but its id does).
# A HOST entity running a consult still reads the hunt 240s threshold.
DEFAULT_THRESHOLD = 300
SENIOR_AGENT_PREFIX = "senior:"
SENIOR_THRESHOLD = 300

# Defense in depth on `open_llm_call`. Correct event pairing (a start closed
# by EITHER `llm_call` or `llm_call_aborted`) is the caller's job, done
# before this dataclass is ever built — but one unpaired event escaping
# every code path must still degrade to the honest `stalled` reading rather
# than a "thinking" lie that never clears. 1800s (30 minutes) is chosen
# comfortably above the longest legitimate single-call wall-clock bound
# anywhere in the system (`config.HUNT_TIMEOUT` = 600s, `SENIOR_TIMEOUT` =
# 300s, `STRIX_RUN_TIMEOUT` = 240s) so a genuinely long-but-alive inference
# is never mislabelled, while a call open far longer than any real call can
# run is correctly treated as abandoned telemetry, not evidence of life.
LLM_CALL_CEILING_S = 1800

# Defense in depth on `open_mcp_retry`, same reasoning as `LLM_CALL_CEILING_S`
# above but with a much tighter ceiling: the MCP watchdog itself is 90s
# (`config.MCP_CALL_TIMEOUT`) and a retry that escalates to an API call is
# bounded at 120s (`config.DS_API_TIMEOUT`) — those are the two real
# watchdogs that are supposed to resolve a retry one way or another. A retry
# flag still open past both of them means the watchdog that was supposed to
# close it has itself failed, which is precisely the moment the operator
# needs to see `stalled`, not a reassuring "busy" spinner. 120s (the larger
# of the two) is used — deliberately far below `hunt`'s own 240s stall
# threshold, so this ceiling actually bites before the phase threshold would
# anyway and doesn't just defeat the purpose by being a second, looser copy
# of it.
MCP_RETRY_CEILING_S = 120

# A run is "ended" (not merely quiet) once the single most recent
# timestamp anywhere in it is older than this. Deliberately NOT
# `max(PHASE_THRESHOLDS.values())` (300s / 5min) -- that is too tight: the
# existing G1 regression test simulates one genuinely stalled agent at
# 840s (14min) of silence mid-`hunt`, which must still read `stalled`, not
# `inactive` ("the run is over"). The real ceiling to clear is every OTHER
# liveness ceiling in this module, not just the phase thresholds --
# `LLM_CALL_CEILING_S` (1800s/30min) is the single longest one anywhere
# here, chosen as comfortably above the longest real call/retry the system
# ever lets run. Doubling it (3600s/1h) gives a run-ended threshold that:
# (a) is unambiguously past every legitimate retry/backoff/watchdog window
# the rest of this module accounts for, so a genuinely still-working run
# never gets mislabelled `inactive`; (b) still catches the real case this
# was built for -- a run whose last event is 102 DAYS old reads `encerrado`
# the same as one 2 hours old; the exact boundary between "very stalled"
# and "ended" only has to be somewhere comfortably past an hour, not
# precisely tuned, because nothing this cockpit watches runs for an hour
# without emitting a single event while still alive. This is the signal
# `compute_status`'s `run_ended` parameter is built from (see
# `app.py::CockpitApp._run_ended`, which reads the live entity timestamps,
# not a separately-tracked fold field, so a test or a future live-patch
# path updating an entity's `last_event_ts` directly is reflected here
# without a re-fold) -- INDEPENDENT of any single entity's own computed
# status, so threading it into `compute_status` cannot create a
# circularity where an entity's label depends on other entities' labels.
#
# This timeout is the FALLBACK, for a run that died without saying goodbye.
# A run that ended cleanly leaves a `session_end` event, and
# `app.py::_run_end_evidence` prefers that ("known") over this silence
# heuristic ("inferred") -- known-ended beats inferred-ended, and the
# banner and the narration both say which one it is.
RUN_ENDED_SILENCE_S = 2 * LLM_CALL_CEILING_S

# Defense in depth on `starting`. An agent that was dispatched and has
# produced NOT ONE event — not even a dispatch/session-start marker — is a
# *stronger* stall signal than one that went quiet mid-phase: at least the
# mid-phase one once proved it was alive. So this ceiling gets no benefit
# of the doubt the other two got: it is set at the shortest real phase
# threshold in `PHASE_THRESHOLDS` (`fingerprint` = 60s) rather than anything
# looser. Past it, a no-event entity reads `stalled` DIRECTLY, in every
# phase: the per-phase thresholds measure silence since the last event, and
# an entity with no events has no such clock — its silence is total, from
# spawn. Routing it through e.g. `hunt`'s 240s threshold would invent
# minutes of imaginary liveness for an agent that has never once spoken.
STARTING_CEILING_S = 60

GLYPHS: dict[Status, str] = {
    "active": "▶",      # ▶
    "thinking": "◉",    # ◉
    "starting": "◎",    # ◎
    "stalled": "■",     # ■
    "inactive": "○",    # ○
}


# Portuguese operator-facing names for each status, for views that show the
# status as a word (the Hosts table). One place, so a view can't invent its
# own or fall back to the raw English token. "travado" matches the status
# bar's "N travados"; "pensando" matches the roster's context string.
STATUS_LABELS: dict[Status, str] = {
    "active": "ativo",
    "thinking": "pensando",
    "starting": "iniciando",
    "stalled": "travado",
    "inactive": "inativo",
}


@dataclass
class EntityState:
    """Everything `compute_status` needs about one host or agent.

    Built by the caller (Tasks 5/7) from the replayed event stream — this
    module never reads events itself. `id` is the stable `agent_id`
    (`"{role}:{host}:{seq}"`) for an agent entity, or the host string for a
    host entity.

    Precondition: a caller constructing a no-event entity (`last_event_ts is
    None`) is expected to supply `spawned_ts`. `compute_status` stays total
    and honest if it does not — an entity with neither carries zero evidence
    of life and reads `stalled`, never an optimistic label.
    """

    kind: Literal["host", "agent"]
    id: str
    phase: str | None
    last_event_ts: float | None
    last_event_type: str | None
    has_verdict: bool = False
    # I1: a SET of open call_ids, not a bool. With HUNT_WAVE_WIDTH>1,
    # several leads can share one host entity (and, once agent_id reaches
    # llm_call* events, possibly the same agent entity across a retry
    # path) -- a bare bool meant call B's close cleared call A's still-
    # open flag. `compute_status` only ever checks truthiness
    # (`if entity.open_llm_call and ...`), which an empty-vs-nonempty set
    # satisfies identically to False/True, so this is a non-breaking
    # field-type change for every reader except the field's own writer.
    open_llm_call: set[str] = field(default_factory=set)
    open_mcp_retry: bool = False
    spawned_ts: float | None = None


def format_duration(seconds: float) -> str:
    """A bounded, human-scale duration: minutes, then hours, then days —
    and a phrase, not a number, past that. `parado 147320m` (102 days,
    verbatim from a real run's roster) is unreadable; the operator needs
    the MAGNITUDE at a glance, not an exact count nobody can place. The
    boundaries intentionally round at the unit that keeps the number small
    (<60 of it) rather than converting at a fixed cutoff, so e.g. 90
    minutes reads "2h", not "90m"."""
    minutes = seconds / 60
    if minutes < 60:
        return f"{max(1, round(minutes))}m"
    hours = minutes / 60
    if hours < 48:
        return f"{round(hours)}h"
    days = hours / 24
    if days < 60:
        return f"{round(days)}d"
    # Absurdly old (two months+ of silence): a number of days stops being
    # a magnitude anyone can place either -- a phrase reads as what it is.
    return "há muito tempo"


def _format_stalled(seconds: float) -> str:
    return f"parado {format_duration(seconds)}"


def _format_ended(seconds: float) -> str:
    return f"encerrado {format_duration(seconds)}"


def compute_status(
    entity: EntityState, now: float, *, run_ended: bool = False
) -> tuple[Status, str]:
    """Return `(status, context)` for one entity at wall-clock time `now`.

    `run_ended` is an OVERRIDE, evaluated before every other branch: a run
    that has ended cannot have an agent mid-inference, mid-retry, still
    starting, or active -- whatever it was doing, it is not still running.
    Every non-verdict entity reads `inactive`/"encerrado", never
    `stalled`/"parado" and never an optimistic `thinking`/`active`/
    `starting`. (Earlier this was a relabel applied AFTER those branches,
    justified by "the required silence already exceeds both ceilings".
    That holds only for the INFERRED end (>= `RUN_ENDED_SILENCE_S` of
    silence, which exceeds `LLM_CALL_CEILING_S` and `MCP_RETRY_CEILING_S`,
    so those branches were unreachable anyway). It does NOT hold for a
    KNOWN end -- a recorded `session_end` marks the run ended immediately,
    with no silence at all, so an entity with a fresh timestamp and an
    open LLM call still rendered `thinking` under a banner saying the run
    was over.) An entity with a verdict stays plain `inactive` with no
    context: it finished on its own, before the end.

    `run_ended` is computed ONCE for the whole run (`app.py::
    _run_end_evidence`), never from another entity's own status, so
    passing it in cannot create a dependency cycle between entities.

    This is the fix for a real, screen-visible lie: a finished run (no
    `session_end` is required or assumed — the stripchat.com repro this
    was found against has none in its last session, it just stops) was
    rendering its hosts as `■ ... parado 147320m` and the status bar as
    "N travados" — the cockpit's loudest alarm, firing on nothing. `■`
    ("stalled") means "an agent is here, working, and has stopped making
    progress" — that claim is false once the run itself is over; there is
    no agent sitting there failing. `inactive`/○ is the honest reading:
    the entity is silent because the run ended, not because it got stuck.

    Precedence (pinned by tests, do not reorder):
      0. `run_ended`  — override: `inactive` ("encerrado ..."), or plain
                        `inactive` if a verdict is present. Nothing below
                        is consulted.
      1. `starting`  — spawned, no own event yet, itself still within
                        `STARTING_CEILING_S` of `spawned_ts` (defense in
                        depth). Past the ceiling, reads `stalled` (or, if
                        `run_ended`, `inactive`) directly — no
                        phase-threshold hop. `spawned_ts is None` too
                        (zero evidence of life) reads `stalled`/`inactive`
                        the same way.
      2. `thinking`   — an open LLM call, itself still within
                        `LLM_CALL_CEILING_S` (defense in depth).
      3. busy-but-quiet — an open MCP retry, itself still within
                        `MCP_RETRY_CEILING_S` (defense in depth); reads as
                        `active` (it is doing something, just not emitting
                        events), not `stalled`.
      4. `inactive`   — a verdict is already present; silence past this
                        point means "finished", not "gave up".
      5. `stalled`/`inactive` — silent past this phase's threshold, no
                        verdict; `inactive` (not `stalled`) if `run_ended`.
      6. `active`     — none of the above; recently/normally active.
    """
    if run_ended:
        if entity.has_verdict and entity.last_event_ts is not None:
            return "inactive", ""
        anchor = entity.last_event_ts if entity.last_event_ts is not None else entity.spawned_ts
        if anchor is None:
            return "inactive", "encerrado"
        return "inactive", _format_ended(max(0.0, now - anchor))

    if entity.last_event_ts is None:
        if entity.spawned_ts is None:
            # Neither an event nor a spawn time: zero evidence of life, so no
            # optimistic label. Pessimistic and honest beats a confident lie.
            return "stalled", "sem sinal"
        elapsed = now - entity.spawned_ts
        if elapsed <= STARTING_CEILING_S:
            return "starting", ""
        # Past the ceiling with zero events ever: silence is total, from
        # spawn. No per-phase threshold hop (those measure silence since a
        # last event this entity never had).
        return "stalled", _format_stalled(elapsed)
    else:
        elapsed = now - entity.last_event_ts

    if entity.open_llm_call and elapsed <= LLM_CALL_CEILING_S:
        return "thinking", "pensando"

    if entity.open_mcp_retry and elapsed <= MCP_RETRY_CEILING_S:
        return "active", ""

    if entity.has_verdict:
        return "inactive", ""

    threshold = PHASE_THRESHOLDS.get(entity.phase, DEFAULT_THRESHOLD)
    if entity.kind == "agent" and str(entity.id).startswith(SENIOR_AGENT_PREFIX):
        threshold = max(threshold, SENIOR_THRESHOLD)
    if elapsed > threshold:
        return "stalled", _format_stalled(elapsed)

    return "active", ""
