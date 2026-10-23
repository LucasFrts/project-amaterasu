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

from dataclasses import dataclass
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
    open_llm_call: bool = False
    open_mcp_retry: bool = False
    spawned_ts: float | None = None


def _format_minutes(seconds: float) -> str:
    minutes = int(round(seconds / 60))
    return f"parado {minutes}m"


def compute_status(entity: EntityState, now: float) -> tuple[Status, str]:
    """Return `(status, context)` for one entity at wall-clock time `now`.

    Precedence (pinned by tests, do not reorder):
      1. `starting`  — spawned, no own event yet, itself still within
                        `STARTING_CEILING_S` of `spawned_ts` (defense in
                        depth). Past the ceiling, reads `stalled`
                        directly (no phase-threshold hop). `spawned_ts is
                        None` too (zero evidence of life) reads `stalled`.
      2. `thinking`   — an open LLM call, itself still within
                        `LLM_CALL_CEILING_S` (defense in depth).
      3. busy-but-quiet — an open MCP retry, itself still within
                        `MCP_RETRY_CEILING_S` (defense in depth); reads as
                        `active` (it is doing something, just not emitting
                        events), not `stalled`.
      4. `inactive`   — a verdict is already present; silence past this
                        point means "finished", not "gave up".
      5. `stalled`    — silent past this phase's threshold, no verdict.
      6. `active`     — none of the above; recently/normally active.
    """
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
        return "stalled", _format_minutes(elapsed)
    else:
        elapsed = now - entity.last_event_ts

    if entity.open_llm_call and elapsed <= LLM_CALL_CEILING_S:
        return "thinking", "pensando"

    if entity.open_mcp_retry and elapsed <= MCP_RETRY_CEILING_S:
        return "active", ""

    if entity.has_verdict:
        return "inactive", ""

    threshold = PHASE_THRESHOLDS[entity.phase]
    if elapsed > threshold:
        return "stalled", _format_minutes(elapsed)

    return "active", ""
