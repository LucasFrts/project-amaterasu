"""Incremental fold: `events.jsonl` -> derived cockpit state.

Spec §9 and §14 decision 9. Replaces the whole-file re-parse `app.py` did on
every poll (measured 88.9 ms `parse_events` + 16.9 ms `cost_report.analyze_run`
= 105.8 ms of every 300 ms tick on an 8.4 MB / 18,973-event log). `cold_fold`
pays for one full pass (over a finished OR in-progress log); `apply` folds
only the newly-tailed events `datasource.EventSource.poll()` hands it — it
never re-reads or re-scans anything already folded.

`CostState` is the one and only place that maintains the fields
`cost_report.analyze_run` computes — the same per-event logic, hand-folded
into one pass instead of called fresh on every tick. No other module may
call `analyze_run` per-tick — that defeats the point of this file existing;
a later view renders `CostState` directly.

Design note on `EntityState.phase`: `liveness.compute_status` is total over
`entity.phase` (it looks the threshold up with `PHASE_THRESHOLDS.get(...,
DEFAULT_THRESHOLD)`, so neither `None` nor a non-canonical token raises — see
the comment in `_touch`). Entities are nonetheless always given a real phase
token rather than `None`, so the roster renders a phase instead of a blank and
the threshold used is the one that actually fits the work: the event's own `phase`,
then the run's last globally-observed phase, then `config.PHASES[0]`
("recon") — never `None`. Every entity is also given `spawned_ts` at the
moment it is first touched, including a no-event agent created from an
`agent_dispatch` marker before it has emitted anything of its own — the hard
requirement carried from the liveness review: a no-event entity with no
`spawned_ts` reads `stalled` at startup, which is a lie.
"""
from __future__ import annotations

import hashlib
import pickle
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

from amaterasu.agent import config
from amaterasu.agent.tui.datasource import EventSource
from amaterasu.agent.tui.liveness import EntityState
from amaterasu.agent.vuln_catalog import normalize_vuln_class

# File name for the incremental-fold cache. Hidden (leading dot) — this is a
# performance cache the cockpit may delete at any time, not run data.
_SNAPSHOT_NAME = ".cockpit_aggregate.pkl"

# `llm_call_aborted` closes an open `llm_call_start` the same way a successful
# `llm_call` does, but — like `analyze_run` — it never contributes to cost or
# the `llm_calls` count: the attempt burned wall-clock, not tokens served.
_ABORT_TYPE = "llm_call_aborted"
_CALL_TYPE = "llm_call"
_CALL_START_TYPE = "llm_call_start"


def _parse_ts(raw: object) -> float | None:
    """Epoch seconds for an event's `ts`, or `None` if missing/unparseable.
    Never raises — a bad timestamp must not abort the fold."""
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


def _tail_digest(path: Path, offset: int) -> str:
    """SHA-256 of the last complete line ending at byte `offset` of `path`.

    Used as part of the snapshot key: re-reading the same line at the same
    offset on load proves the bytes the fold ended on are still there, which
    a `(size, mtime)` pair cannot (a truncate-and-rewrite to the same size,
    or two writes inside one mtime tick, both defeat it)."""
    start = max(0, offset - 65536)
    with path.open("rb") as f:
        f.seek(start)
        chunk = f.read(offset - start)
    body = chunk[:-1] if chunk.endswith(b"\n") else chunk
    return hashlib.sha256(body[body.rfind(b"\n") + 1:]).hexdigest()


@dataclass
class CostState:
    """Every field `cost_report.analyze_run` computes, maintained
    incrementally. Shapes mirror `analyze_run`'s own output dict exactly so a
    future caller can diff the two during the migration."""

    cost_by_phase: dict[str, dict] = field(default_factory=dict)
    cost_by_host: dict[str, dict] = field(default_factory=dict)
    tool_frequency: dict[str, dict] = field(default_factory=dict)
    loop_incidents: list = field(default_factory=list)
    phase_fanout: dict[str, int] = field(default_factory=dict)
    top_calls: list = field(default_factory=list)
    leads_without_verdict: int = 0
    capped_mid_investigation: list = field(default_factory=list)
    budget: dict = field(
        default_factory=lambda: {"alloc": {}, "reclaimed": 0, "abandoned": []}
    )
    flows: dict = field(
        default_factory=lambda: {"recorded": 0, "cost_usd": 0.0, "stalled": 0}
    )
    battery: dict = field(
        default_factory=lambda: {
            "sent": 0,
            "strong": 0,
            "weak": 0,
            "confirmed_via_gate": 0,
        }
    )
    # Not in `analyze_run`'s own dict (it only ever returns `top_calls`, a
    # length-10 slice) — this is the true total, fixing app.py:238's bug
    # where `len(top_calls)` was displayed labelled "llm calls".
    llm_calls: int = 0
    # The cockpit's OWN model usage -- the chat panel (Tasks 16/17),
    # accumulated by `app.py::_apply_chat_answer`, never by a `_HANDLERS`
    # entry here (there is no `events.jsonl` event for it) — kept
    # structurally separate from `cost_by_phase`/`cost_by_host` so it can
    # never be accidentally merged into the pipeline's own spend. `None`
    # means NOT MEASURED (a formatted 0.0 would read as a real
    # measurement of zero spend); only a float is ever a measurement.
    chat_cost_usd: float | None = None
    # I9: counted independently of chat_cost_usd so the Cost view can tell
    # "nenhuma pergunta feita ainda" (0 answers) apart from "N respostas,
    # custo não reportado pelo provedor local" (>0 answers, still no
    # cost) -- under the DEFAULT provider the cheap tier is local ollama,
    # whose llm_cost_usd(...) returns None, so a real session of answered
    # questions used to read exactly like no chat ever happened.
    chat_answers: int = 0


@dataclass
class HealthState:
    """Deterministic diagnostics for the Health view (spec §6.5). Everything
    here is append-only or latest-wins, never recomputed from raw history."""

    degraded_tools: dict[str, dict] = field(default_factory=dict)
    lead_unreachable: list = field(default_factory=list)
    loop_incidents: list = field(default_factory=list)
    policy_denies: list = field(default_factory=list)
    human_needed: list = field(default_factory=list)
    # Latest `subsystem(name="arsenal_health")` detail, or None if the run
    # never emitted one. "Latest wins" matches `cost_report.health_section`.
    arsenal_health: dict | None = None
    # `mcp_retry` (transient MCP call retried) and `mcp_pool_drain` (a
    # session-pool respawn failed, the pool permanently shrank) from
    # `agent/deepseek/mcp_bridge.py` -- append-only, newest last. Added for
    # the Health view's `mcp` section (Task 14); no prior consumer read
    # either event type anywhere in the cockpit before this.
    mcp_events: list = field(default_factory=list)


@dataclass
class RunState:
    hosts: dict[str, EntityState] = field(default_factory=dict)
    agents: dict[str, EntityState] = field(default_factory=dict)
    findings: list = field(default_factory=list)
    leads: list = field(default_factory=list)
    cost: CostState = field(default_factory=CostState)
    health: HealthState = field(default_factory=HealthState)
    event_count: int = 0
    phase: str = ""
    # The run's own first/last event wall-clock time (parsed off the
    # events' own `ts`, never the cockpit process's clock) — used for the
    # real run duration (Chrome's meta line) and for `run_ended`
    # (liveness.RUN_ENDED_SILENCE_S past `last_event_ts` means nothing in
    # the run can still be legitimately working). `None` until at least
    # one event with a parseable `ts` has been folded.
    first_event_ts: float | None = None
    last_event_ts: float | None = None
    # KNOWN end-of-run evidence: the orchestrator emits `session_end` when
    # a run finishes cleanly. True from that event until a later
    # `session_start` (a resumed run) clears it. Absence proves nothing --
    # a run that crashed or was killed never says goodbye -- which is why
    # `app.py::_run_end_evidence` falls back to the silence heuristic.
    session_ended: bool = False
    session_end_reason: str | None = None

    @staticmethod
    def empty() -> "RunState":
        return RunState()


class Aggregator:
    """Folds an apex's event stream into one `RunState`, incrementally.

    `cold_fold(path)` does one full pass (via `EventSource`, so malformed and
    partial trailing lines are handled exactly as the live tailer handles
    them). `apply(events)` folds already-parsed events — no file I/O, no
    re-scan of anything folded before.
    """

    def __init__(self) -> None:
        self.apex: str | None = None
        self._events_path: Path | None = None
        # Byte offset `cold_fold` folded to. `None` once `apply()` has folded
        # anything on top: the state then covers events past that offset, so
        # it can no longer be keyed to the file honestly.
        self._folded_offset: int | None = None
        self._reset_state()

    def _reset_state(self) -> None:
        self.state = RunState()
        # Aliases onto the same objects `self.state` holds — mutating these
        # mutates `self.state.cost` / `self.state.health` directly.
        self.cost = self.state.cost
        self.health = self.state.health
        # Private incremental accumulators for fields that are not plain
        # running sums/dicts (see module docstring + handlers below).
        self._open_calls: dict[str, list[EntityState]] = {}
        self._llm_call_events: list[dict] = []
        self._closed_leads: set[str] = set()
        self._verdicted_leads: set[str] = set()
        self._leads_by_key: dict[str, dict] = {}
        # Last good event timestamp: an event whose own `ts` is malformed
        # still demonstrably happened, no earlier than the one before it.
        self._last_ts: float | None = None
        # Set only by handlers that invalidate `_finalize()`'s outputs, so an
        # idle tick (or an unrelated event type) costs nothing.
        self._dirty = False

    # -- entity bookkeeping --------------------------------------------------

    def _touch(
        self,
        store: dict[str, EntityState],
        kind: str,
        entity_id: str,
        ev: dict,
        ts: float | None,
    ) -> EntityState:
        """Record that `ev` belongs to entity `entity_id`, creating it (with
        `spawned_ts`) on first sight. Never leaves `phase` as `None`."""
        # `ev_phase` is stored on the entity unvalidated -- non-canonical
        # tokens do travel with `host=`/`agent_id=` (e.g. "senior" from
        # `_run_consult`), but `liveness.compute_status` is total by
        # construction over `entity.phase` (see `PHASE_THRESHOLDS.get(...,
        # DEFAULT_THRESHOLD)`), so an unrecognized token here degrades to a
        # fallback ceiling instead of raising.
        ent = store.get(entity_id)
        ev_phase = ev.get("phase") or None
        if ent is None:
            phase = ev_phase or self.state.phase or config.PHASES[0]
            ent = EntityState(
                kind=kind,
                id=entity_id,
                phase=phase,
                last_event_ts=None,
                last_event_type=None,
                spawned_ts=ts,
            )
            store[entity_id] = ent
        if ev_phase:
            ent.phase = ev_phase
        if ts is not None:
            ent.last_event_ts = ts
        ent.last_event_type = ev.get("type")
        return ent

    def _spawn_agent_if_absent(self, agent_id: str, ev: dict, ts: float | None) -> None:
        """`agent_dispatch` creates the CHILD agent's entity before the child
        has emitted anything of its own — a no-event entity, so `spawned_ts`
        is mandatory here (see module docstring). A no-op if the agent has
        already been touched (e.g. replayed out of order)."""
        if agent_id in self.state.agents:
            return
        phase = ev.get("phase") or self.state.phase or config.PHASES[0]
        self.state.agents[agent_id] = EntityState(
            kind="agent",
            id=agent_id,
            phase=phase,
            last_event_ts=None,
            last_event_type=None,
            spawned_ts=ts,
        )

    # -- per-event-type handlers ---------------------------------------------
    # Each handler receives the already-touched host/agent EntityState (or
    # None if the event carried no host/agent_id). The generic touch in
    # `_fold_one` already ran before any handler fires, so event_count and
    # last_event_ts/last_event_type are correct even for a type with no
    # handler at all — this is what keeps an unmodelled event type from ever
    # making its emitting entity look stalled.

    def _h_agent_dispatch(self, ev, ts, host_ent, agent_ent) -> None:
        detail = ev.get("detail") or {}
        child_id = detail.get("agent_id")
        if child_id:
            self._spawn_agent_if_absent(child_id, ev, ts)
        # A lead becomes visible the moment it is actually dispatched, not
        # only once it is dead (spec §6.4 / Task 13 follow-up). The real
        # per-lead dispatch emit site (`orchestrator.py`'s wave-prepare
        # loop) carries `lead_key`; a dispatch with no `lead_key` (e.g. the
        # senior-consult dispatch) never reaches this branch. `outcome:
        # None` is the explicit "no verdict yet" marker `views/leads.py`
        # already reads -- see that module's `_row_for`. Insert-only: a
        # lead already present (its own later-arriving `hunt_verdict`, or a
        # replayed/duplicate dispatch) is never clobbered back to "open".
        # `vuln_class` is normalized here (`normalize_vuln_class`) because
        # BOTH real `hunt_verdict` emit sites store the normalized form
        # (`orchestrator.py:2792`, `:2991`) while the dispatch emit site
        # stores it raw (`:3650`) -- without this, the class column would
        # visibly change the instant a lead closes, reading as a different
        # fact than it is (review fix round 2, Important #2).
        lead_key = detail.get("lead_key")
        if lead_key and lead_key not in self._leads_by_key:
            self._dirty = True
            self._leads_by_key[lead_key] = {
                "lead_key": lead_key, "host": ev.get("host"),
                "vuln_class": normalize_vuln_class(detail.get("vuln_class") or ""),
                "outcome": None,
                # I10: the real per-lead turn budget, when this dispatch
                # carried one (orchestrator.py's wave-prepare loop; the
                # senior-consult dispatch above never reaches this branch
                # at all, so it never has to invent one). None is the
                # honest "not recorded for this lead" case views/leads.py
                # already renders as a named gap.
                "max_turns": detail.get("max_turns"),
            }

    def _open_call_targets(self, host_ent, agent_ent) -> list[EntityState]:
        return [e for e in (host_ent, agent_ent) if e is not None]

    def _h_llm_call_start(self, ev, ts, host_ent, agent_ent) -> None:
        targets = self._open_call_targets(host_ent, agent_ent)
        call_id = (ev.get("detail") or {}).get("call_id")
        # I1: record THIS call's own id on each target entity, not a bare
        # flag -- with HUNT_WAVE_WIDTH>1, several leads can share one host
        # entity. A fallback synthetic id still disambiguates two starts
        # with no call_id at all (pre-call_id logs), rather than letting
        # them collapse into one flag either.
        tracking_id = call_id or f"_anon:{id(ev)}"
        for e in targets:
            e.open_llm_call.add(tracking_id)
        if call_id:
            self._open_calls[call_id] = targets

    def _close_call(self, ev, host_ent, agent_ent) -> None:
        call_id = (ev.get("detail") or {}).get("call_id")
        targets = self._open_calls.pop(call_id, None) if call_id else None
        if targets is None:
            targets = self._open_call_targets(host_ent, agent_ent)
        for e in targets:
            if call_id:
                # I1: discard only THIS call's id -- a sibling call still
                # open on a shared entity (same host, concurrent lead)
                # must stay marked open. `discard` (not `remove`) so a
                # close with no matching open id (already closed) is a
                # no-op rather than a KeyError.
                e.open_llm_call.discard(call_id)
            else:
                # No call_id to correlate by (malformed/pre-call_id
                # event) -- can't disambiguate which open call this
                # closes, so fall back to the old flat-flag behavior
                # (clear everything) rather than leaking a phantom
                # tracking id forever.
                e.open_llm_call.clear()

    def _h_llm_call(self, ev, ts, host_ent, agent_ent) -> None:
        self._close_call(ev, host_ent, agent_ent)
        detail = ev.get("detail") or {}
        self.cost.llm_calls += 1
        self._llm_call_events.append(ev)
        self._dirty = True
        for bucket, key in (
            (self.cost.cost_by_phase, ev.get("phase")),
            (self.cost.cost_by_host, ev.get("host")),
        ):
            b = bucket.setdefault(
                key or "—",
                {
                    "cost_usd": 0.0,
                    "input_tokens": 0,
                    "output_tokens": 0,
                    "calls": 0,
                    "cache_hit_tokens": 0,
                },
            )
            b["cost_usd"] += detail.get("cost_usd") or 0.0
            b["input_tokens"] += detail.get("input_tokens") or 0
            b["output_tokens"] += detail.get("output_tokens") or 0
            b["calls"] += 1
            b["cache_hit_tokens"] += detail.get("cache_hit_tokens") or 0

    def _h_llm_call_aborted(self, ev, ts, host_ent, agent_ent) -> None:
        self._close_call(ev, host_ent, agent_ent)

    def _h_hunt_verdict(self, ev, ts, host_ent, agent_ent) -> None:
        detail = ev.get("detail") or {}
        for e in (host_ent, agent_ent):
            if e is not None:
                e.has_verdict = True
        lead_key = detail.get("lead_key")
        if not lead_key:
            return
        self._dirty = True
        self._verdicted_leads.add(lead_key)
        # I10: `detail` here never carries `max_turns` (no real
        # `hunt_verdict` emit site does) -- preserve the one the dispatch
        # entry seeded, or this replace would silently drop it the
        # instant the lead closes.
        prior_max_turns = (self._leads_by_key.get(lead_key) or {}).get("max_turns")
        self._leads_by_key[lead_key] = {
            **detail, "host": ev.get("host"),
            "max_turns": detail.get("max_turns", prior_max_turns),
        }
        if (
            detail.get("outcome") == "capped"
            and detail.get("cut_reason") != "no_progress"
        ):
            self.cost.capped_mid_investigation.append(lead_key)

    def _h_pivot(self, ev, ts, host_ent, agent_ent) -> None:
        lead_key = (ev.get("detail") or {}).get("lead_key")
        if lead_key:
            self._dirty = True
            self._closed_leads.add(lead_key)

    def _h_finding(self, ev, ts, host_ent, agent_ent) -> None:
        self.state.findings.append(
            {**(ev.get("detail") or {}), "host": ev.get("host"), "ts": ev.get("ts")}
        )

    def _h_tool_run(self, ev, ts, host_ent, agent_ent) -> None:
        detail = ev.get("detail") or {}
        f = self.cost.tool_frequency.setdefault(
            detail.get("tool", "?"), {"count": 0, "duration_ms": 0}
        )
        f["count"] += 1
        f["duration_ms"] += detail.get("duration_ms") or 0

    def _h_loop_detected(self, ev, ts, host_ent, agent_ent) -> None:
        detail = ev.get("detail") or {}
        self.cost.loop_incidents.append(detail)
        self.health.loop_incidents.append(detail)

    def _h_phase_change(self, ev, ts, host_ent, agent_ent) -> None:
        key = (ev.get("detail") or {}).get("new")
        self.cost.phase_fanout[key] = self.cost.phase_fanout.get(key, 0) + 1

    def _h_budget_alloc(self, ev, ts, host_ent, agent_ent) -> None:
        detail = ev.get("detail") or {}
        self.cost.budget["alloc"][detail.get("host", "—")] = detail.get("share") or 0

    def _h_budget_reclaim(self, ev, ts, host_ent, agent_ent) -> None:
        self.cost.budget["reclaimed"] += (ev.get("detail") or {}).get("amount") or 0

    def _h_host_abandoned(self, ev, ts, host_ent, agent_ent) -> None:
        detail = ev.get("detail") or {}
        self.cost.budget["abandoned"].append(
            {"host": detail.get("host", "—"), "reason": detail.get("reason", "—")}
        )

    def _h_flow_record_stop(self, ev, ts, host_ent, agent_ent) -> None:
        detail = ev.get("detail") or {}
        self.cost.flows["recorded"] += 1
        self.cost.flows["cost_usd"] += detail.get("cost_usd") or 0.0
        if detail.get("status") in ("stalled", "unavailable"):
            self.cost.flows["stalled"] += 1

    def _h_battery_oracle(self, ev, ts, host_ent, agent_ent) -> None:
        detail = ev.get("detail") or {}
        self.cost.battery["sent"] += 1
        tier = detail.get("tier")
        if tier == "strong":
            self.cost.battery["strong"] += 1
        elif tier == "weak":
            self.cost.battery["weak"] += 1

    def _h_subsystem(self, ev, ts, host_ent, agent_ent) -> None:
        detail = ev.get("detail") or {}
        name = detail.get("name")
        if name == "battery_bridge":
            self.cost.battery["confirmed_via_gate"] += detail.get("confirmed") or 0
        elif name == "arsenal_health":
            self.health.arsenal_health = detail

    def _h_tool_degraded(self, ev, ts, host_ent, agent_ent) -> None:
        detail = ev.get("detail") or {}
        self.health.degraded_tools.setdefault(detail.get("tool"), detail)

    def _h_policy_deny(self, ev, ts, host_ent, agent_ent) -> None:
        self.health.policy_denies.append({**(ev.get("detail") or {}), "host": ev.get("host")})

    def _h_human_needed(self, ev, ts, host_ent, agent_ent) -> None:
        self.health.human_needed.append(
            {**(ev.get("detail") or {}), "host": ev.get("host"), "ts": ev.get("ts")}
        )

    def _h_lead_unreachable(self, ev, ts, host_ent, agent_ent) -> None:
        self.health.lead_unreachable.append({**(ev.get("detail") or {}), "host": ev.get("host")})

    def _h_mcp_event(self, ev, ts, host_ent, agent_ent) -> None:
        self.health.mcp_events.append(
            {**(ev.get("detail") or {}), "type": ev.get("type"), "host": ev.get("host")}
        )

    def _h_session_start(self, ev, ts, host_ent, agent_ent) -> None:
        self.state.session_ended = False
        self.state.session_end_reason = None

    def _h_session_end(self, ev, ts, host_ent, agent_ent) -> None:
        self.state.session_ended = True
        self.state.session_end_reason = (ev.get("detail") or {}).get("reason")

    _HANDLERS = {
        "session_start": _h_session_start,
        "session_end": _h_session_end,
        "agent_dispatch": _h_agent_dispatch,
        _CALL_START_TYPE: _h_llm_call_start,
        _CALL_TYPE: _h_llm_call,
        _ABORT_TYPE: _h_llm_call_aborted,
        "hunt_verdict": _h_hunt_verdict,
        "pivot": _h_pivot,
        "finding": _h_finding,
        "tool_run": _h_tool_run,
        "tool_call": _h_tool_run,
        "loop_detected": _h_loop_detected,
        "phase_change": _h_phase_change,
        "budget_alloc": _h_budget_alloc,
        "budget_reclaim": _h_budget_reclaim,
        "host_abandoned": _h_host_abandoned,
        "flow_record_stop": _h_flow_record_stop,
        "battery_oracle": _h_battery_oracle,
        "subsystem": _h_subsystem,
        "tool_degraded": _h_tool_degraded,
        "policy_deny": _h_policy_deny,
        "human_needed": _h_human_needed,
        "lead_unreachable": _h_lead_unreachable,
        "mcp_retry": _h_mcp_event,
        "mcp_pool_drain": _h_mcp_event,
        # `mcp_server_skipped` (a whole MCP server dropped at build time --
        # filtered/unresolved-command/malformed-env/unresolved-env/spawn-failed,
        # `agent/deepseek/mcp_bridge.py::McpBridge._emit_skip`) folds through the
        # same generic `_h_mcp_event` handler as its siblings -- no new
        # HealthState field, same append-only `mcp_events` list.
        "mcp_server_skipped": _h_mcp_event,
    }

    # -- the fold -------------------------------------------------------------

    def _fold_one(self, ev: dict) -> None:
        if not isinstance(ev, dict):
            return
        self.state.event_count += 1
        ts = _parse_ts(ev.get("ts"))
        if ts is None:
            ts = self._last_ts
        else:
            self._last_ts = ts
            self.state.last_event_ts = ts
            if self.state.first_event_ts is None:
                self.state.first_event_ts = ts
        if ev.get("phase"):
            self.state.phase = ev["phase"]

        host = ev.get("host")
        host_ent = self._touch(self.state.hosts, "host", host, ev, ts) if host else None
        agent_id = ev.get("agent_id")
        agent_ent = (
            self._touch(self.state.agents, "agent", agent_id, ev, ts) if agent_id else None
        )

        handler = self._HANDLERS.get(ev.get("type"))
        if handler is not None:
            handler(self, ev, ts, host_ent, agent_ent)

    def _finalize(self) -> RunState:
        if not self._dirty:
            return self.state
        self._dirty = False
        # Derived, not stored incrementally: both are cheap to recompute from
        # the small accumulators above (bounded by the count of llm_call /
        # pivot / hunt_verdict events, never by the full event stream), so
        # recomputing them here on every fold does not reintroduce the
        # whole-log rescan this module exists to remove.
        self.cost.top_calls = sorted(
            self._llm_call_events,
            key=lambda e: (
                (e.get("detail") or {}).get("cost_usd") or 0.0,
                (e.get("detail") or {}).get("num_turns") or 0,
            ),
            reverse=True,
        )[:10]
        self.cost.leads_without_verdict = len(self._closed_leads - self._verdicted_leads)
        self.state.leads = list(self._leads_by_key.values())
        return self.state

    def cold_fold(self, path: Path) -> RunState:
        """One full pass over `path`, from byte 0 (not just since the last
        `session_start`) — a post-mortem on a finished run needs everything."""
        path = Path(path)
        self._reset_state()
        self.apex = path.parent.name
        self._events_path = path
        source = EventSource(path, from_session_start=False)
        for ev in source.poll():
            self._fold_one(ev)
        self._folded_offset = source._last_size
        return self._finalize()

    def apply(self, events: Iterable[dict]) -> RunState:
        """Fold already-parsed events (as handed by `EventSource.poll()`)
        into the running state. No file I/O, no re-scan of prior events."""
        for ev in events:
            self._fold_one(ev)
            self._folded_offset = None
        return self._finalize()

    # -- snapshot -------------------------------------------------------------

    @staticmethod
    def snapshot_path(apex: str, *, targets_dir: Path | None = None) -> Path:
        base = Path(targets_dir) if targets_dir else config.TARGETS_DIR
        return base / apex / _SNAPSHOT_NAME

    def save_snapshot(self) -> None:
        """Persist the state AND the private accumulators behind it, keyed to
        `(byte offset folded to, digest of the last folded line)` of the file
        `cold_fold` read. Restoring only `state` would leave the accumulators
        empty, and the next `apply()` would silently wipe leads/top_calls."""
        if self.apex is None or self._events_path is None or self._folded_offset is None:
            raise RuntimeError("save_snapshot() requires a cold_fold(path) with no apply() since")
        snap_path = self.snapshot_path(self.apex, targets_dir=self._events_path.parent.parent)
        snap_path.parent.mkdir(parents=True, exist_ok=True)
        # One dump, so shared references (e.g. `_open_calls` -> EntityState
        # objects inside `state`) keep their identity across the round trip.
        payload = {
            "offset": self._folded_offset,
            "digest": _tail_digest(self._events_path, self._folded_offset),
            "state": self.state,
            "acc": {
                "open_calls": self._open_calls,
                "llm_call_events": self._llm_call_events,
                "closed_leads": self._closed_leads,
                "verdicted_leads": self._verdicted_leads,
                "leads_by_key": self._leads_by_key,
                "last_ts": self._last_ts,
            },
        }
        with snap_path.open("wb") as f:
            pickle.dump(payload, f)


def load_snapshot(apex: str, *, targets_dir: Path | None = None) -> Aggregator | None:
    """Return an `Aggregator` indistinguishable from one that folded the whole
    log, or `None` (caller cold-folds) if there is no readable snapshot or the
    file is no longer exactly what was folded: its size differs from the
    folded offset, or the last folded line no longer reads identically."""
    base = Path(targets_dir) if targets_dir else config.TARGETS_DIR
    events_path = base / apex / "events.jsonl"
    snap_path = Aggregator.snapshot_path(apex, targets_dir=targets_dir)
    if not snap_path.exists() or not events_path.exists():
        return None
    try:
        with snap_path.open("rb") as f:
            payload = pickle.load(f)
        offset = payload["offset"]
        if events_path.stat().st_size != offset:
            return None
        if _tail_digest(events_path, offset) != payload["digest"]:
            return None
        acc = payload["acc"]
        agg = Aggregator()
        agg.state = payload["state"]
        agg._open_calls = acc["open_calls"]
        agg._llm_call_events = acc["llm_call_events"]
        agg._closed_leads = acc["closed_leads"]
        agg._verdicted_leads = acc["verdicted_leads"]
        agg._leads_by_key = acc["leads_by_key"]
        agg._last_ts = acc["last_ts"]
    except (OSError, pickle.PickleError, EOFError, AttributeError, KeyError, TypeError):
        return None
    agg.cost = agg.state.cost
    agg.health = agg.state.health
    agg.apex = apex
    agg._events_path = events_path
    agg._folded_offset = offset
    return agg
