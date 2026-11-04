"""The derived analyst brief for the Home screen.

Spec: `docs/superpowers/plans/2026-10-24-tui-home-screen.md`, Task 1. Pure,
no I/O, no Textual import. Every sentence traces to a field in `state.json`
or a counted event -- no `or "?"` filler that reads as a fact, no estimated
count, no "probably"/"provavelmente". A field that is absent says so
("sem eventos"), matching the rest of the cockpit's convention of naming an
absence rather than inventing a zero for it (see `liveness.py`'s "sem
sinal").

`build_brief` is the pure core; `brief_for_target` is the thin I/O wrapper
that reads `state.json` + `events.jsonl` under `targets_dir/<apex>` through
an injectable `read_fn`, asks `runlock.is_running` whether an orchestrator
is still attached to this apex, and reads a spawn-time anchor off the
pidfile's/`state.json`'s mtime through an injectable `mtime_fn`. It derives
the picker-row fields (host/live counts) directly from the SAME parsed
`state` dict `read_fn` already produced -- it never calls
`picker.scan_targets` itself, so an injected `read_fn` is not silently
half-ignored and a single-target brief does not re-scan (and re-parse every
OTHER target's events.jsonl) the whole targets directory. The bulk Home
screen path scans once and calls `build_brief` directly per already-scanned
row instead of going through this wrapper at all -- and because `build_brief`
touches no filesystem itself, that bulk caller needs a real spawn-time
anchor per row. `spawned_ts` carries NO default: a caller must pass either
an explicit anchor (`spawn_anchor(apex_dir)`, the module-level helper below,
the same pidfile-mtime-then-state.json-mtime derivation `brief_for_target`
uses internally) or an explicit `None` -- there is no silent fallback to
omit by accident. `picker.scan_targets` itself now also computes and
carries this anchor on every row it returns (`row["spawn_anchor"]`), so the
ordinary bulk caller (`build_brief(row, ..., spawned_ts=row.get("spawn_anchor"))`)
gets a real anchor for free from the SAME scan, with nothing extra to
remember. Omitting `spawned_ts` outright (not even an explicit `None`)
renders every RUNNING, event-less row -- including every target the
operator just launched from this very screen -- as the honest-but-loud
`stalled` reading (see `test_running_with_no_spawn_anchor_at_all_reads_stalled`),
indistinguishable from a genuinely wedged run.

Status and glyph are not recomputed here -- they come straight from
`liveness.compute_status`/`GLYPHS`, the same module the cockpit itself uses,
so a target can be seen as `stalled` from the Home screen without attaching
(the roster's G1 rule, applied at the entry point). Whether a NOT-RUNNING
target ended cleanly, crashed, or ran out of tokens is not re-derived from
the pidfile alone (a dead pidfile means only "no process is attached now",
never "it finished cleanly") -- it is read off
`amaterasu.agent.telemetry.compute_health_from`, the same deterministic,
already-tested classifier `picker.py`'s health column uses, so a crashed
run cannot render identically to a `session_end{reason:done}` run."""
from __future__ import annotations

import json
import os
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from amaterasu.agent import config, runlock, telemetry
from amaterasu.agent.fs_safe import exists_safe
from amaterasu.agent.tui import liveness

# How many DISTINCT (type, reason) blockers are rendered. A blocker is a
# property of the whole run, not of its last few events -- `human_needed`
# at `auth_hunt` (meaning the entire post-login surface was never hunted)
# must still surface even after dozens of later `validate`/`report` events,
# so the whole event list is scanned (newest first), not a tail window.
_BLOCKER_SCAN_CAP = 5

# Event types that are a blocker when found, verbatim-sourced (the raw
# `detail` field named, never paraphrased into an invented severity word).
_BLOCKER_TYPES = ("limit_hit", "human_needed")

# A sourced `reason` can quote target-derived text; capped to this width
# (+ ellipsis) before it ever reaches a blocker string (Task 7 Ruling 4).
_BLOCKER_REASON_MAX_LEN = 120


@dataclass(frozen=True)
class Brief:
    """The derived analyst brief for one target. `facts` holds at most 4
    short declaratives; `blockers` holds verbatim-sourced stop signals."""

    apex: str
    headline: str
    facts: tuple[str, ...]
    next_move: str
    blockers: tuple[str, ...]
    status: str
    glyph: str


def _parse_ts(raw: object) -> float | None:
    """Epoch seconds for an event's `ts`, or `None` if missing/unparseable.
    Never raises -- a bad timestamp must not abort the brief. Same format
    `aggregate.py`/`chat.py` already parse (`%Y-%m-%dT%H:%M:%SZ`)."""
    if not isinstance(raw, str) or not raw:
        return None
    try:
        return (
            datetime.strptime(raw, "%Y-%m-%dT%H:%M:%SZ")
            .replace(tzinfo=timezone.utc)
            .timestamp()
        )
    except ValueError:
        return None


def _blocker_key_and_text(ev: dict) -> tuple[tuple[str, object], str] | None:
    ev_type = ev.get("type")
    if ev_type not in _BLOCKER_TYPES:
        return None
    detail = ev.get("detail") if isinstance(ev.get("detail"), dict) else {}
    # Task 7 Ruling 4 (part 2): fall through to `marker` only when the
    # `reason` KEY is wholly ABSENT -- a present-but-empty `reason` ("")
    # IS the recorded evidence and must not be silently swapped for a
    # different field (`{"reason": "", "marker": "quota"}` must not
    # render as "limit_hit: quota", which would not be the reason that
    # was actually recorded).
    if "reason" in detail:
        reason = detail.get("reason")
    else:
        reason = detail.get("marker")
    if reason:
        reason_str = reason if isinstance(reason, str) else repr(reason)
        # Task 7 Ruling 4 (part 1), corrected by Finding 3: a sourced
        # `reason` can quote target-derived text (a response excerpt, a
        # header value) verbatim -- truncate to a fixed width so a single
        # event cannot push the Home layout apart. Markup is NOT escaped
        # here: this module's own `blockers` field is documented
        # verbatim-sourced data, and `screen.py` already escapes the
        # WHOLE rendered brief at its one render boundary
        # (`_escape_markup(render_brief_text(brief))`) before it reaches
        # Textual. Escaping here too double-escapes -- the operator would
        # see literal backslashes instead of the recorded reason -- and
        # duplicates the safety property across two layers, which is how
        # the next non-Rich consumer (a log line, a plain print, a future
        # JSON export) inherits backslashes that were never actually in
        # the source text. Leave sanitizing-for-display to that one
        # render boundary; this layer only bounds the length.
        if len(reason_str) > _BLOCKER_REASON_MAX_LEN:
            reason_str = reason_str[:_BLOCKER_REASON_MAX_LEN] + "…"
        text = f"{ev_type}: {reason_str}"
    else:
        text = str(ev_type)
    # `reason` goes into a dedupe set's key below (`seen: set[...]`), so it
    # must be hashable. Today's emitters only ever write a str reason, but
    # a hand-edited/torn events.jsonl line or a future structured-reason
    # emitter can hand this a dict/list, which would raise `TypeError:
    # unhashable type` out of the `if key in seen:` membership test on the
    # very FIRST such event (not only on a duplicate) -- aborting the whole
    # brief for that target, in violation of this module's own
    # degrade-don't-raise contract (`_parse_ts`'s docstring, the
    # bad-utf8/non-dict-event-line test). Project to something hashable for
    # the key; `text` above already stringifies `reason` via the f-string.
    key_reason = reason if isinstance(reason, (str, int, float, bool, type(None))) else repr(reason)
    return (ev_type, key_reason), text


def _subdomain_counts(state: dict | None) -> tuple[int, int] | None:
    """(total, live) over well-formed entries of `state["subdomains"]`, or
    `None` when `state` carries no measurement at all (absent/unreadable
    state, never a fabricated 0). Mirrors `picker._subdomain_stats` without
    importing a private helper from another module."""
    if not isinstance(state, dict):
        return None
    subs = state.get("subdomains")
    # An absent (or non-list) `subdomains` key means recon never wrote one --
    # "no measurement taken" -- distinct from a present-but-empty list, which
    # IS a real measured zero. Collapsing both to `(0, 0)` via `or []` was
    # the exact "sem medição de hosts" vs "0 hosts mapped" conflation this
    # module's own comment at the call site forbids.
    if not isinstance(subs, list):
        return None
    rows = [s for s in subs if isinstance(s, dict)]
    live = sum(1 for s in rows if s.get("live"))
    return len(rows), live


def build_brief(row: dict, *, state: dict | None, events: list[dict] | None,
                 running: bool, now: float, spawned_ts: float | None,
                 state_unreadable: bool = False,
                 events_unreadable: bool = False) -> Brief:
    """Pure. `row` is a `picker.scan_targets`-shaped row (at least `apex`,
    optionally `subdomain_count`/`live_count`/...); `state`/`events` are the
    raw parsed contents of `state.json`/`events.jsonl` (or `None` when
    absent/unreadable -- `state_unreadable=True` distinguishes "state.json
    exists but is not parseable JSON" from "never ran", which otherwise
    look identical once both have collapsed to `state is None`).
    `spawned_ts` is a spawn-time anchor (epoch seconds, e.g. the pidfile's
    mtime) used only when there is not one real event to anchor liveness
    to -- it carries NO default, by design: a caller must pass either a
    real anchor (`spawn_anchor(apex_dir)`, or `row.get("spawn_anchor")` for
    a row produced by `picker.scan_targets`, which now carries it) or an
    explicit `None`. The old `=None` default let the spawn-anchor
    obligation this module's own docstring describes be skipped silently
    -- a bulk caller that simply forgot `spawned_ts=...` would paint the
    cockpit's loudest alarm on every freshly launched target with no
    signal anything was wrong at the call site. Never mutates any of its
    three dict/list inputs."""
    apex = str(row.get("apex"))

    phase_raw = None
    if isinstance(state, dict) and state.get("phase"):
        phase_raw = str(state.get("phase"))
    elif row.get("phase") and row.get("phase") != "?":
        phase_raw = str(row.get("phase"))
    phase_known = bool(phase_raw) and phase_raw in config.PHASES

    total = row.get("subdomain_count")
    host_count_known = isinstance(total, int)
    # "sem medição de hosts" (no measurement taken) is NOT the same claim as
    # "0 hosts mapped" -- the former is absence of data, the latter is a
    # real measured zero. Conflating them renders a target nobody has
    # scanned yet identically to one that was scanned and found empty.
    host_part = f"{total} hosts mapeados" if host_count_known else "sem medição de hosts"

    # Every element is a dict from here on -- a JSON scalar/array line in
    # events.jsonl (or a non-dict item in an externally-supplied `events`
    # list) is dropped here, once, so every downstream read below can
    # assume a dict without re-checking.
    safe_events: list[dict] | None
    if isinstance(events, list):
        safe_events = [e for e in events if isinstance(e, dict)]
    else:
        safe_events = None

    # -- liveness: reuse compute_status, never re-derive the stall logic ----
    # `.get("ts")`, not a subscript: `_parse_ts`'s own contract is "never
    # raises -- a bad timestamp must not abort the brief" (its docstring),
    # and a well-formed dict event line that simply lacks a `ts` key (a
    # legacy schema, a hand-edited line, or a torn O_APPEND write) is a real
    # input this module must degrade on, not crash on.
    last_ts = _parse_ts(safe_events[-1].get("ts")) if safe_events else None
    event_spawned_ts = _parse_ts(safe_events[0].get("ts")) if safe_events else None
    last_type = safe_events[-1].get("type") if safe_events else None

    # Task 7 Rulings 2 & 5 (Findings 2/5): a FUTURE event timestamp (NFS
    # skew, a touched file, a VM clock jump -- the same clock-input class
    # Ruling 2 already names) is not evidence of life either. Left
    # unguarded, a future `last_ts` makes `compute_status`'s ordinary
    # `elapsed = now - last_event_ts` negative, which can satisfy
    # `elapsed <= LLM_CALL_CEILING_S`/fail every `elapsed > threshold`
    # check and fall through to a permanent `active` reading -- worse than
    # the "starting forever" failure the Task 6 ruling banned, since
    # `active` suppresses the stall blocker entirely. Treated as no
    # timestamp at all (`None`), same as the spawn anchor below, never
    # clamped to `now` (clamping would fabricate a timestamp that was
    # never actually recorded).
    if last_ts is not None and last_ts > now:
        last_ts = None
    if event_spawned_ts is not None and event_spawned_ts > now:
        event_spawned_ts = None

    # Anchor preference: a real first event beats the injected spawn-time
    # anchor beats nothing. Deliberately NOT falling back to `now` when the
    # run is RUNNING with zero events -- that anchor is recomputed on every
    # render, so its age can never advance and `liveness.STARTING_CEILING_S`
    # (the deliberate "a no-event entity gets no benefit of the doubt, read
    # `stalled` past 60s of total silence" rule) could never bite: a hung
    # orchestrator that wrote its pidfile and then wedged (egress bringup,
    # browser login, a stuck LLM call) would render as a healthy young run
    # forever. A real anchor (the pidfile's mtime) must come from the
    # caller via `spawned_ts` -- `brief_for_target` already threads it; a
    # caller with no real anchor gets the honest `compute_status` reading
    # (which, for a no-event entity with `spawned_ts=None`, is `stalled` --
    # zero evidence of life, by `EntityState`'s own documented precondition)
    # rather than a fabricated one.
    # Finding 7: the pidfile/`state.json`-mtime anchor is only evidence of
    # life while a process is actually attached (`running`). When
    # `running` is False, no process exists to have touched that file
    # moments ago -- an mtime anchor at that point is not evidence, it is
    # a stale fact about a dead run, and granting it the `starting` grace
    # (`compute_status`'s `elapsed <= STARTING_CEILING_S` branch) is
    # exactly the "wedged orchestrator rendering as a healthy young run"
    # lie Ruling 2 banned, reached through `running=False` instead of
    # through the clock. A real first EVENT (`event_spawned_ts`) is still
    # honored either way -- that is actual evidence something happened.
    effective_spawned_ts = event_spawned_ts
    if effective_spawned_ts is None and running:
        effective_spawned_ts = spawned_ts

    # Task 7 Ruling 2: a FUTURE anchor (NFS skew, a touched file, a VM
    # clock jump) is not evidence of life. `elapsed = now - spawned_ts`
    # negative would hold `compute_status`'s `starting` branch
    # (`elapsed <= STARTING_CEILING_S`) open forever -- the exact failure
    # (a wedged orchestrator rendering as a healthy young run) the Task 6
    # ruling banned, reached through the clock instead of through a
    # fabricated anchor. Treated as no anchor at all (`None`), not clamped
    # to `now` -- clamping would reintroduce the fabricated anchor by
    # another name.
    if effective_spawned_ts is not None and effective_spawned_ts > now:
        effective_spawned_ts = None

    entity = liveness.EntityState(
        kind="host", id=apex,
        phase=phase_raw if phase_known else None,
        last_event_ts=last_ts, last_event_type=last_type,
        has_verdict=False, spawned_ts=effective_spawned_ts,
    )

    # -- not-running: crashed / token-exhausted / done, never "pidfile says
    # no" alone. A dead pidfile means only "no process is attached now" --
    # it is NOT evidence the run ended cleanly. `compute_health_from` is
    # the same deterministic, already-tested classifier `picker.py`'s
    # health column uses; `run_ended` (the hard override into
    # `compute_status`'s `inactive` branch) is true only for its "done"/
    # "idle" readings, never for "crashed"/"token-exhausted" -- those fall
    # through to `compute_status`'s ordinary silence-based stalled logic
    # instead, so a crash still reads `stalled`/`■` with a blocker naming
    # it, not a clean "execução encerrada".
    health: str | None = None
    if running:
        run_ended = False
    elif events_unreadable:
        # Task 7 Ruling 3 + Finding 4: `events_unreadable` from
        # `brief_for_target` means the target DID run (`never_ran` is
        # false) and its event stream is EITHER unreadable (missing file
        # or a read error) OR present but parsed to zero records (a torn
        # write, an empty file) -- never "a run that cleanly produced
        # zero events".
        # `compute_health_from([])` returns "idle" (`run_ended=True`,
        # status `inactive`, headline "execução encerrada"), which would
        # assert a CLEAN END from an absence of evidence -- a crashed run
        # whose event stream cannot be read must not render identically
        # to `session_end{reason:done}`. Skip the classifier entirely;
        # `run_ended` stays False so the ordinary silence-based status
        # still applies honestly.
        run_ended = False
    else:
        health = telemetry.compute_health_from(
            safe_events or [], now=datetime.fromtimestamp(now, tz=timezone.utc)
        )
        run_ended = health in ("done", "idle")

    status, status_ctx = liveness.compute_status(entity, now, run_ended=run_ended)
    glyph = liveness.GLYPHS[status]

    # -- headline -------------------------------------------------------------
    if state is None and state_unreadable:
        headline = f"{apex}: state.json ilegível, {host_part}"
    elif state is None:
        headline = f"{apex}: nunca executado, {host_part}"
    elif phase_raw is None:
        headline = f"{apex}: fase desconhecida, {host_part}"
    elif not phase_known:
        headline = f"{apex}: fase não reconhecida no state.json ({phase_raw}), {host_part}"
    elif running:
        headline = f"{apex}: {phase_raw} em andamento, {host_part}"
    elif events_unreadable:
        # Absence of a readable event stream is not a measured clean end --
        # named explicitly, matching the Findings popup's "indisponível"
        # convention for an absent measurement.
        headline = f"{apex}: eventos indisponível na fase {phase_raw}, {host_part}"
    elif health == "crashed":
        headline = f"{apex}: execução interrompida (crash) na fase {phase_raw}, {host_part}"
    elif health == "token-exhausted":
        headline = f"{apex}: execução interrompida (tokens esgotados) na fase {phase_raw}, {host_part}"
    else:
        headline = f"{apex}: execução encerrada na fase {phase_raw}, {host_part}"

    # -- facts (<=4, every one traced to a counted field) ---------------------
    facts: list[str] = []
    if host_count_known:
        if total:
            live = row.get("live_count")
            # `live_count` absent (or not an int) is "no measurement taken"
            # for the live/dead breakdown -- the SAME rule `host_count_known`
            # just applied to `subdomain_count` above. A default-0 here
            # would pass a fabricated "(0 ativos)" for a real measured
            # count whenever a caller builds a row with `subdomain_count`
            # set but `live_count` omitted.
            if isinstance(live, int):
                facts.append(f"{total} subdomínios mapeados ({live} ativos)")
            else:
                facts.append(f"{total} subdomínios mapeados")
        else:
            facts.append("nenhum subdomínio mapeado ainda")

    if not safe_events:
        facts.append("sem eventos")
    else:
        # Only `detail.confirmed is True` is a confirmed finding -- the
        # field the validate gate (7-Q gate) actually writes. The SAME
        # event type fires for a raw, unvalidated hunt candidate with
        # `confirmed: False` (orchestrator.py's hunt phase), so an absent
        # or False flag is never counted as confirmation (`== True`, never
        # `.get("confirmed", True)`). A promoted finding emits this event
        # TWICE (candidate, then promote) -- counted as written, not
        # de-duplicated to one logical finding, matching what the stream
        # actually records.
        confirmed_count = 0
        unconfirmed_count = 0
        for e in safe_events:
            if e.get("type") != "finding":
                continue
            detail = e.get("detail") if isinstance(e.get("detail"), dict) else {}
            if detail.get("confirmed") is True:
                confirmed_count += 1
            else:
                unconfirmed_count += 1
        if confirmed_count:
            facts.append(f"{confirmed_count} achado(s) confirmado(s)")
        else:
            facts.append("nenhum achado confirmado até agora")
        if unconfirmed_count:
            facts.append(f"{unconfirmed_count} candidato(s) não validado(s)")

        # A `session_end{reason:"budget_exhausted"}` names how many ranked
        # leads were never hunted (`detail.unhunted`) -- the single most
        # hunt-relevant number on the screen for that run; it must not be
        # silently dropped just because it is carried on the terminal event
        # rather than counted across the stream.
        last_ev = safe_events[-1]
        if last_ev.get("type") == "session_end":
            end_detail = last_ev.get("detail") if isinstance(last_ev.get("detail"), dict) else {}
            unhunted = end_detail.get("unhunted")
            if isinstance(unhunted, int) and unhunted > 0:
                facts.append(f"{unhunted} lead(s) ranqueado(s) nunca caçado(s) (budget esgotado)")

    if phase_raw and not phase_known:
        facts.append(f"fase não reconhecida no state.json: {phase_raw}")

    if safe_events and last_type:
        facts.append(f"último evento: {last_type}")

    facts_t = tuple(facts[:4])

    # -- blockers (verbatim-sourced, not paraphrased into a severity) --------
    blockers: list[str] = []
    if status == "stalled":
        # The G1 rule, applied at the entry point: a stall is visible without
        # attaching. `status_ctx` is `liveness.compute_status`'s own context
        # string ("parado 17m") -- reused, not re-derived here.
        blockers.append(f"execução travada ({status_ctx})" if status_ctx else "execução travada")
    if not running and health == "crashed":
        blockers.append(
            f"execução crashou na fase {phase_raw or 'desconhecida'} (sem session_end)"
        )
    elif not running and health == "token-exhausted":
        blockers.append(
            f"execução interrompida por limite de tokens na fase {phase_raw or 'desconhecida'}"
        )
    elif not running and events_unreadable:
        blockers.append("eventos indisponíveis -- fim da execução não confirmado")
    if safe_events:
        last_ev = safe_events[-1]
        if last_ev.get("type") == "session_end":
            end_detail = last_ev.get("detail") if isinstance(last_ev.get("detail"), dict) else {}
            unhunted = end_detail.get("unhunted")
            if isinstance(unhunted, int) and unhunted > 0:
                blockers.append(f"budget esgotado: {unhunted} lead(s) não caçado(s)")

        # Rank before capping: `human_needed` (the entire post-login
        # surface never hunted) must survive even when several distinct
        # `limit_hit` markers (one provider rate-limit marker is common on
        # an ordinary long run -- provider.py/deepseek/provider.py each
        # emit one per marker, and validate/report run after auth_hunt)
        # appear more recently. A single cap over BOTH types, applied in
        # newest-first scan order, let five distinct `limit_hit` markers
        # starve `human_needed` out of the brief entirely -- the cap must
        # bound how much is RENDERED, never decide which class of blocker
        # the operator gets to see.
        seen: set[tuple[str, object]] = set()
        human_texts: list[str] = []
        limit_texts: list[str] = []
        for ev in reversed(safe_events):
            found = _blocker_key_and_text(ev)
            if found is None:
                continue
            key, text = found
            if key in seen:
                continue
            seen.add(key)
            if key[0] == "human_needed":
                human_texts.append(text)
            else:
                limit_texts.append(text)
        blockers.extend(human_texts[:_BLOCKER_SCAN_CAP])
        remaining = max(0, _BLOCKER_SCAN_CAP - len(human_texts))
        blockers.extend(limit_texts[:remaining])

    # -- next move -------------------------------------------------------------
    if state is None and state_unreadable:
        # F11: an unreadable state.json means the target DID run (a
        # root-owned arsenal artifact, the case fs_safe.py's own docstring
        # calls routine) -- "start a fresh hunt" is the one sentence this
        # branch must never say on unknown data. Falling through to the
        # `state is None` branch below would say exactly that.
        next_move = "investigar a execução -- state.json ilegível (permissão?)"
    elif state is None:
        next_move = "iniciar uma hunt para começar a mapear este alvo"
    elif running:
        if status == "stalled":
            next_move = "anexar ao cockpit — a execução parece travada"
        else:
            next_move = "anexar ao cockpit para acompanhar a execução"
    elif events_unreadable:
        # Finding 7: an unreadable event stream is not the same claim as
        # "a fresh run is spinning up" (the old fall-through below) nor
        # "a clean finish" -- name the actual problem (an unreadable
        # stream means the end of the run cannot be confirmed either way).
        next_move = "investigar a execução -- stream de eventos ilegível"
    elif health == "crashed":
        next_move = "retomar a hunt (execução interrompida) ou revisar o state.json"
    elif health == "token-exhausted":
        next_move = "retomar a hunt após repor o budget de tokens"
    else:
        next_move = "iniciar uma nova hunt ou revisar os achados já registrados"

    return Brief(
        apex=apex, headline=headline, facts=facts_t, next_move=next_move,
        blockers=tuple(blockers), status=status, glyph=glyph,
    )


def _default_read(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return None


def _default_mtime(path: Path) -> float | None:
    try:
        return path.stat().st_mtime
    except OSError:
        return None


def spawn_anchor(
    apex_dir: Path, *, mtime_fn: Callable[[Path], float | None] | None = None,
) -> float | None:
    """The spawn-time anchor (epoch seconds) for a run with not one event
    yet: the orchestrator's pidfile mtime (written at session_start) if
    present, else `state.json`'s own mtime, else `None`. Public and
    module-level -- not inlined into `brief_for_target` -- because the
    bulk Home screen path (`build_brief` called directly per
    `picker.scan_targets` row, per this module's own docstring) has no
    other way to get a real anchor for a RUNNING, event-less row: skipping
    it reads as the honest-but-loud `stalled` for every freshly launched
    target (see `test_running_with_no_spawn_anchor_at_all_reads_stalled`).
    `mtime_fn` defaults to a real `Path.stat().st_mtime` read; inject it
    for hermetic tests the same way `brief_for_target` does."""
    mtime = mtime_fn or _default_mtime
    anchor = mtime(runlock.path(apex_dir))
    if anchor is None:
        anchor = mtime(apex_dir / "state.json")
    return anchor


def _parse_state(raw: str | None) -> dict | None:
    if raw is None:
        return None
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return None
    return data if isinstance(data, dict) else None


def _parse_events(raw: str | None) -> list[dict] | None:
    if raw is None:
        return None
    records: list[dict] = []
    for line in raw.splitlines():
        line = line.strip()
        if line:
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(obj, dict):
                records.append(obj)
    return records


def _is_safe_apex(apex: str) -> bool:
    """A target name must be a single path component: no separator, no
    `.`/`..`, not absolute, no control character (incl. a newline). Refuses
    anything that would let `targets_dir / apex` escape the targets
    directory or read an unrelated file."""
    if not apex or apex in (".", ".."):
        return False
    if os.sep in apex or (os.altsep and os.altsep in apex):
        return False
    if any(ord(c) < 32 for c in apex):
        return False
    if Path(apex).is_absolute():
        return False
    return True


def brief_for_target(
    apex: str, *, targets_dir: Path, now: float,
    read_fn: Callable[[Path], str | None] | None = None,
    is_running_fn: Callable[[Path], bool] | None = None,
    mtime_fn: Callable[[Path], float | None] | None = None,
    exists_fn: Callable[[Path], bool] | None = None,
) -> Brief:
    """The thin I/O wrapper around `build_brief`. Reads `state.json` and
    `events.jsonl` under `targets_dir/<apex>` through `read_fn` (default:
    real file reads; injectable for hermetic tests). `is_running_fn`
    defaults to `runlock.is_running` -- reused, never re-derived. `apex` is
    validated as a single path component BEFORE any read, so a `..`, an
    absolute path, or an embedded newline is refused rather than read."""
    if not _is_safe_apex(apex):
        return Brief(
            apex=apex,
            headline=f"{apex}: nome de alvo inválido, recusado",
            facts=(),
            next_move="verificar o nome do alvo",
            blockers=("nome de alvo inválido",),
            status="inactive",
            glyph=liveness.GLYPHS["inactive"],
        )

    targets_dir = Path(targets_dir)
    apex_dir = targets_dir / apex
    read = read_fn or _default_read
    mtime = mtime_fn or _default_mtime
    is_running = is_running_fn or runlock.is_running

    state_path = apex_dir / "state.json"
    state_raw = read(state_path)
    state = _parse_state(state_raw)
    # F11: `state_raw is not None and state is None` only caught a
    # state.json that WAS read as text but failed to parse as JSON -- it
    # could not tell "never ran" (no file at all) from "ran, but this read
    # hit an OSError" (EACCES on a root-owned arsenal artifact, the case
    # `fs_safe.py`'s own docstring calls routine), because `_default_read`
    # collapses BOTH a missing file and a PermissionError to the SAME
    # `None` `state_raw`. `exists(state_path)` (default: `exists_safe`,
    # which itself never raises on EACCES) is consulted so a file that is
    # physically present but unreadable on THIS read is distinguished from
    # one that is genuinely absent -- the same distinction `scan_all`
    # already makes via its own `not_readable` partition.
    state_exists = (exists_fn or exists_safe)(state_path)
    state_unreadable = state is None and state_exists
    events = _parse_events(read(apex_dir / "events.jsonl"))
    # Finding 1: "never ran" (no `state.json` at all, and it is not that
    # `state.json` is unreadable -- `never_ran` below) must NOT also carry
    # the "events stream is unreadable" alarm just because there is no
    # `events.jsonl` either -- a target nobody has ever launched has, by
    # definition, no event stream to be unreadable, and flagging it as
    # one renders the stalled alarm plus an unconfirmed-end blocker on an
    # execution that never happened. `events_unreadable` only means
    # something for a target that DID run.
    never_ran = state is None and not state_unreadable
    # Task 7 Ruling 3 + Finding 4: zero evidence of a readable, non-empty
    # event stream -- EITHER the read failed (`events is None`: missing
    # file or an OSError/UnicodeDecodeError in `_default_read`) OR it
    # succeeded but produced not one parseable record (`not events`: a
    # torn final write, or a genuinely empty file -- `_parse_events`
    # collapses both to `[]`, which is indistinguishable from "read and
    # found truly empty", so neither may be read as a measured clean
    # finish either). Threaded through so `build_brief` never reads
    # either absence as `compute_health_from([]) == "idle"` == a clean
    # finish.
    events_unreadable = (events is None or not events) and not never_ran
    running = is_running(apex_dir)

    # Row fields come straight from the SAME parsed `state` this function
    # just read through `read_fn` -- never a second, non-injectable
    # `picker.scan_targets(targets_dir)` disk scan. That call used to
    # silently ignore whatever `read_fn` supplied (host counts came only
    # from its own real-filesystem read) and re-parsed every OTHER
    # target's events.jsonl on every single-target brief.
    counts = _subdomain_counts(state)
    row: dict = {"apex": apex}
    if counts is not None:
        row["subdomain_count"], row["live_count"] = counts

    # Spawn-time anchor for a run with not one event yet -- see
    # `spawn_anchor`'s docstring. Both candidate mtimes are already on disk
    # and deterministic -- this lets a just-launched run read `starting`,
    # not the false "stalled"/"sem sinal" alarm that `None` unconditionally
    # produced.
    spawned_ts = spawn_anchor(apex_dir, mtime_fn=mtime)

    return build_brief(
        row, state=state, events=events, running=running, now=now,
        spawned_ts=spawned_ts, state_unreadable=state_unreadable,
        events_unreadable=events_unreadable,
    )
