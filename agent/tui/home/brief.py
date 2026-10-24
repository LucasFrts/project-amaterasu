"""The derived analyst brief for the Home screen.

Spec: `docs/superpowers/plans/2026-10-24-tui-home-screen.md`, Task 1. Pure,
no I/O, no Textual import. Every sentence traces to a field in `state.json`
or a counted event -- no `or "?"` filler that reads as a fact, no estimated
count, no "probably"/"provavelmente". A field that is absent says so
("sem eventos"), matching the rest of the cockpit's convention of naming an
absence rather than inventing a zero for it (see `liveness.py`'s "sem
sinal").

`build_brief` is the pure core; `brief_for_target` is the thin I/O wrapper
that reads `state.json` + `events.jsonl` through an injectable `read_fn` and
asks `runlock.is_running` whether an orchestrator is still attached to this
apex. Status and glyph are not recomputed here -- they come straight from
`liveness.compute_status`/`GLYPHS`, the same module the cockpit itself uses,
so a target can be seen as `stalled` from the Home screen without attaching
(the roster's G1 rule, applied at the entry point)."""
from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from amaterasu.agent import config, runlock
from amaterasu.agent.tui import liveness, picker

# How many of the tail events are inspected for a blocker marker
# (`limit_hit`/`human_needed`). Small on purpose -- this is "what is stopping
# the operator from looking away right now", not a history.
_BLOCKER_TAIL = 5

# Event types that are a blocker when found in the tail, verbatim-sourced
# (the raw `detail` field named, never paraphrased into an invented
# severity word).
_BLOCKER_TYPES = ("limit_hit", "human_needed")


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


def _blocker_text(ev: dict) -> str | None:
    ev_type = ev.get("type")
    if ev_type not in _BLOCKER_TYPES:
        return None
    detail = ev.get("detail") if isinstance(ev.get("detail"), dict) else {}
    reason = detail.get("reason") or detail.get("marker")
    return f"{ev_type}: {reason}" if reason else str(ev_type)


def build_brief(row: dict, *, state: dict | None, events: list[dict] | None,
                 running: bool, now: float) -> Brief:
    """Pure. `row` is a `picker.scan_targets` row shape (at least `apex`,
    optionally `subdomain_count`/`live_count`/...); `state`/`events` are the
    raw parsed contents of `state.json`/`events.jsonl` (or `None` when
    absent/unreadable). Never mutates any of its three dict/list inputs."""
    apex = str(row.get("apex"))

    phase_raw = None
    if isinstance(state, dict) and state.get("phase"):
        phase_raw = str(state.get("phase"))
    elif row.get("phase") and row.get("phase") != "?":
        phase_raw = str(row.get("phase"))
    phase_known = bool(phase_raw) and phase_raw in config.PHASES

    total = row.get("subdomain_count")
    host_count_known = isinstance(total, int)
    host_part = f"{total} hosts mapeados" if host_count_known else "nenhum host mapeado ainda"

    safe_events = events if isinstance(events, list) else None

    # -- liveness: reuse compute_status, never re-derive the stall logic ----
    last_ts = _parse_ts(safe_events[-1].get("ts")) if safe_events else None
    spawned_ts = _parse_ts(safe_events[0].get("ts")) if safe_events else None
    last_type = (
        safe_events[-1].get("type")
        if safe_events and isinstance(safe_events[-1], dict) else None
    )
    entity = liveness.EntityState(
        kind="host", id=apex,
        phase=phase_raw if phase_known else None,
        last_event_ts=last_ts, last_event_type=last_type,
        has_verdict=False, spawned_ts=spawned_ts,
    )
    status, status_ctx = liveness.compute_status(entity, now, run_ended=not running)
    glyph = liveness.GLYPHS[status]

    # -- headline -------------------------------------------------------------
    if state is None:
        headline = f"{apex}: nunca executado, {host_part}"
    elif phase_raw is None:
        headline = f"{apex}: fase desconhecida, {host_part}"
    elif not phase_known:
        headline = f"{apex}: fase não reconhecida no state.json ({phase_raw}), {host_part}"
    elif running:
        headline = f"{apex}: {phase_raw} em andamento, {host_part}"
    else:
        headline = f"{apex}: execução encerrada na fase {phase_raw}, {host_part}"

    # -- facts (<=4, every one traced to a counted field) ---------------------
    facts: list[str] = []
    if host_count_known:
        if total:
            live = row.get("live_count")
            live = int(live) if isinstance(live, int) else 0
            facts.append(f"{total} subdomínios mapeados ({live} ativos)")
        else:
            facts.append("nenhum subdomínio mapeado ainda")

    if not safe_events:
        facts.append("sem eventos")
    else:
        finding_count = sum(
            1 for e in safe_events if isinstance(e, dict) and e.get("type") == "finding"
        )
        if finding_count:
            facts.append(f"{finding_count} achado(s) confirmado(s)")
        else:
            facts.append("nenhum achado confirmado até agora")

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
    if safe_events:
        for ev in safe_events[-_BLOCKER_TAIL:]:
            if not isinstance(ev, dict):
                continue
            text = _blocker_text(ev)
            if text:
                blockers.append(text)

    # -- next move -------------------------------------------------------------
    if state is None:
        next_move = "iniciar uma hunt para começar a mapear este alvo"
    elif running:
        if status == "stalled":
            next_move = "anexar ao cockpit — a execução parece travada"
        else:
            next_move = "anexar ao cockpit para acompanhar a execução"
    else:
        next_move = "iniciar uma nova hunt ou revisar os achados já registrados"

    return Brief(
        apex=apex, headline=headline, facts=facts_t, next_move=next_move,
        blockers=tuple(blockers), status=status, glyph=glyph,
    )


def _default_read(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8")
    except OSError:
        return None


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
                records.append(json.loads(line))
            except json.JSONDecodeError:
                pass
    return records


def brief_for_target(
    apex: str, *, targets_dir: Path, now: float,
    read_fn: Callable[[Path], str | None] | None = None,
    is_running_fn: Callable[[Path], bool] | None = None,
) -> Brief:
    """The thin I/O wrapper around `build_brief`. Reads `state.json` and
    `events.jsonl` under `targets_dir/<apex>` through `read_fn` (default:
    real file reads; injectable for hermetic tests). `is_running_fn`
    defaults to `runlock.is_running` -- reused, never re-derived."""
    targets_dir = Path(targets_dir)
    apex_dir = targets_dir / apex
    read = read_fn or _default_read
    is_running = is_running_fn or runlock.is_running

    state = _parse_state(read(apex_dir / "state.json"))
    events = _parse_events(read(apex_dir / "events.jsonl"))
    running = is_running(apex_dir)

    # Row shape comes from `picker.scan_targets` -- never re-derived here. A
    # never-run target has no state.json, so scan_targets skips it; the
    # fallback carries only `apex`, and `build_brief` treats `host_count_known`
    # as False rather than inventing a 0 it never measured.
    rows = {r["apex"]: r for r in picker.scan_targets(targets_dir)}
    row = rows.get(apex) or {"apex": apex}

    return build_brief(row, state=state, events=events, running=running, now=now)
