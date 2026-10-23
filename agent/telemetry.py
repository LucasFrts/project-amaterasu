"""Append-only JSONL event log per apex — decisions, phase changes, findings,
crash/limit detection. Never rewrites lines; safe to tail with `tail -f`."""
from __future__ import annotations

import json
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from amaterasu.agent.notify import format_alert, should_desktop_notify
from amaterasu.agent.session import scrub as _scrub_session

HEARTBEAT_INTERVAL = 15.0
CRASH_MULTIPLIER = 2  # crash if last heartbeat is older than this * interval

_UNSET = object()  # sentinel: distinguish "leave host unchanged" from "clear host"


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class EventLog:
    def __init__(self, apex_dir: Path, *, notifier=None):
        self.path = Path(apex_dir) / "events.jsonl"
        self._notifier = notifier
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._heartbeat_thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._current_phase: str | None = None
        self._current_host: str | None = None
        self._current_agent_id: str | None = None
        self._current_parent_id: str | None = None
        self._seq = 0
        self._last_llm_call_id: str | None = None
        self._scrub_ctx: dict | None = None
        self._agent_seq: dict[tuple[str, str], int] = {}
        if self.path.exists():
            self._seq = sum(
                1 for l in self.path.read_text(encoding="utf-8").splitlines() if l.strip()
            )

    def set_scrub(self, ctx: dict | None) -> None:
        """Register the active session (AuthContext) so every event serialized to
        events.jsonl afterward has session secret values redacted. Never LLM
        judgment — a pure string-replace over the known cookie/header values."""
        self._scrub_ctx = ctx

    def emit(self, type: str, *, host: str | None = None,
              phase: str | None = None, detail: dict | None = None,
              parent: str | None = None, agent_id: str | None = None) -> str:
        with self._lock:
            eid = f"e{self._seq}"
            rec = {"id": eid, "parent": parent, "ts": _now(), "host": host,
                   "phase": phase, "type": type, "detail": detail or {}}
            if agent_id is not None:
                # New (additive) field: omitted entirely when absent so existing
                # logs/readers that don't know about it are unaffected — unlike
                # `parent`, which has always been written (even as null).
                rec["agent_id"] = agent_id
            line = json.dumps(rec) + "\n"
            if self._scrub_ctx:
                line = _scrub_session(line, self._scrub_ctx)
            try:
                with self.path.open("a", encoding="utf-8") as f:
                    f.write(line)
                self._seq += 1
                if type == "llm_call":
                    self._last_llm_call_id = eid
            except OSError as exc:
                # Telemetry must never be a single point of failure for the hunt
                # pipeline. Log the error to stdout and continue.
                print(f"telemetry: failed to write event ({exc}) — continuing")
            if self._notifier is not None and should_desktop_notify(type, detail or {}):
                try:
                    title, body = format_alert(type, host, detail or {})
                    self._notifier.send(title, body, urgency="critical")
                except Exception:
                    pass  # a notify failure must never break emit
            return eid

    def subsystem(self, name: str, *, host: str | None = None,
                  phase: str | None = None, agent_id: str | None = None,
                  parent: str | None = None, **counters) -> None:
        """Record that a pipeline subsystem ran, with the counters that prove it
        did work (`error=` marks a failure).

        A subsystem that emits nothing is indistinguishable from one that silently
        became a no-op after a merge — that gap is what this grammar closes, and
        eval/health_report.py grades every run against it. Counters must be
        JSON-serializable scalars; anything else is stringified rather than
        allowed to raise, because telemetry may never abort a hunt."""
        detail: dict = {"name": name}
        for k, v in counters.items():
            detail[k] = v if isinstance(v, (str, int, float, bool, type(None))) else repr(v)
        self.emit("subsystem", host=host, phase=phase, detail=detail,
                  agent_id=agent_id, parent=parent)

    def next_agent_id(self, role: str, host: str | None = None) -> str:
        """Stable id for one dispatched agent's whole lifetime: "{role}:{host}:{seq}".
        `seq` disambiguates two agents of the same role on the same host within one
        run (e.g. two sequential hunt leads on the same host). Call once per
        dispatched agent and reuse the same id on every event it emits."""
        key = (role, host or "")
        with self._lock:
            self._agent_seq[key] = self._agent_seq.get(key, 0) + 1
            seq = self._agent_seq[key]
        return f"{role}:{host or ''}:{seq}"

    def note_position(self, *, phase: str | None = None, host=_UNSET,
                       agent_id=_UNSET, parent=_UNSET) -> None:
        """Track current phase/host/agent so heartbeats and provider events
        (llm_call/tool_call read _current_host/_current_agent_id at emit
        time) carry live context. Passing host=None (or agent_id=None)
        explicitly clears it (back to global); omitting either leaves it
        unchanged, so a phase-only call doesn't wipe it.

        I1: `_current_agent_id` is set per dispatched lead (orchestrator.py's
        wave worker, inside its own thread, right before it hands control to
        the provider) so `emit_llm_call_start`/`_emit_llm_call` can stamp the
        agent_id that finally lets the roster's thinking glyph (`◉`) appear
        for an agent entity -- previously only host/phase ever reached those
        events, so `aggregate._h_llm_call_start` resolved agent_ent=None for
        every real run. Same caveat as `_current_host`: this is shared
        mutable state on one EventLog instance, read by whichever thread
        happens to be making a provider call at that moment -- correct for
        the common case (one lead, one thread, note_position called right
        before its own provider call) but not strictly thread-isolated
        under HUNT_WAVE_WIDTH>1, exactly like `_current_host` already is."""
        if phase is not None:
            self._current_phase = phase
        if host is not _UNSET:
            self._current_host = host
        if agent_id is not _UNSET:
            self._current_agent_id = agent_id
        if parent is not _UNSET:
            # I1 follow-up: a provider's llm_call* events must carry the
            # SAME parent (the lead's own agent_dispatch id) every other
            # dispatch-tree event for this lead carries -- an agent_id
            # with no parent breaks the causal-tree invariant
            # agent/graph.py's build_graph() (and the TUI Reasoning
            # view's tree mode) relies on for every agent_id-bearing
            # event.
            self._current_parent_id = parent


    def last_llm_call_id(self) -> str | None:
        """Id of the most recently successfully-emitted llm_call event, or None.
        Used to link a batch triage call's per-host marker events back to the
        one event that carries the real cost/token numbers."""
        return self._last_llm_call_id

    def start_heartbeat(self, interval: float = HEARTBEAT_INTERVAL) -> None:
        if self._heartbeat_thread is not None:
            return
        self._stop.clear()

        def _loop():
            while not self._stop.wait(interval):
                self.emit("heartbeat", host=self._current_host,
                           phase=self._current_phase)

        self._heartbeat_thread = threading.Thread(target=_loop, daemon=True)
        self._heartbeat_thread.start()

    def stop_heartbeat(self) -> None:
        if self._heartbeat_thread is None:
            return
        self._stop.set()
        self._heartbeat_thread.join(timeout=1.0)
        self._heartbeat_thread = None


def parse_events(events_path: Path) -> list[dict]:
    """Read an events.jsonl file and return all records as a list of dicts.
    Missing file returns []; malformed lines are silently skipped."""
    path = Path(events_path)
    if not path.exists():
        return []
    records: list[dict] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError:
                pass
    return records


def _parse_ts(ts: str) -> datetime:
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def compute_health_from(records: list[dict], *, now: datetime | None = None) -> str:
    """Status decision over already-parsed event records. Never LLM judgment.

    Priority: last session_end wins; limit_hit → token-exhausted; stale last
    event → crashed; fresh last event → running; empty list → idle."""
    now = now or datetime.now(timezone.utc)
    if not records:
        return "idle"

    last = records[-1]
    last_type = last.get("type")

    if last_type == "session_end":
        detail = last.get("detail") or {}
        # Both reasons are a clean terminus — the run finished. `budget_exhausted`
        # means ranked leads remain (surfaced via detail.unhunted), NOT a crash.
        return "done" if detail.get("reason") in ("done", "budget_exhausted") else "idle"

    if last_type == "limit_hit":
        return "token-exhausted"

    try:
        age = (now - _parse_ts(last["ts"])).total_seconds()
    except (KeyError, ValueError):
        return "crashed"

    if age > HEARTBEAT_INTERVAL * CRASH_MULTIPLIER:
        return "crashed"
    return "running"


def host_health(records: list[dict], host: str, *, now: datetime | None = None) -> str:
    """Status for a single host.

    Liveness is a property of the PROCESS, not the host: a host emits events
    only while it is actively being worked, so its own last event goes stale
    between steps (e.g. a core host sits idle while the fingerprint sweep is
    busy on another host). Measuring per-host staleness in isolation therefore
    flags every not-currently-active host as "crashed" even though the run is
    healthy. So we decide crash/done/token-exhaustion from the GLOBAL stream
    (which carries a heartbeat every 15s); a host with any events of its own is
    "running" whenever the run as a whole is still alive, and "idle" if it has
    no events yet."""
    filtered = [r for r in records if r.get("host") == host]
    if not filtered:
        return "idle"
    g = compute_health_from(records, now=now)
    # Terminal/known run states propagate to the host; otherwise it's running.
    return g if g in ("crashed", "token-exhausted", "done") else "running"


def host_phase(records: list[dict], host: str) -> str:
    """Latest phase seen on a record for *host*; returns 'init' if none found."""
    phase = "init"
    for r in records:
        if r.get("host") == host and r.get("phase"):
            phase = r["phase"]
    return phase


def compute_health(events_path: Path, *, now: datetime | None = None) -> str:
    """Deterministic status from an apex's events.jsonl. Never LLM judgment.

    Priority: last session_end wins if it's truly the last line; otherwise a
    recent limit_hit means token-exhausted; otherwise a stale heartbeat (no
    session_end after it) means crashed; a fresh heartbeat means running;
    no file / empty file means idle.

    Preserves crash-on-truncated-last-line behaviour; delegates status decision
    to compute_health_from."""
    if not events_path.exists():
        return "idle"
    lines = [l for l in events_path.read_text(encoding="utf-8").splitlines() if l.strip()]
    if not lines:
        return "idle"

    # Parse records, treating malformed/incomplete last line as crash.
    records = []
    for i, l in enumerate(lines):
        try:
            records.append(json.loads(l))
        except json.JSONDecodeError:
            # Malformed JSON line (likely truncated from a crash)
            if i == len(lines) - 1:
                return "crashed"
            raise

    return compute_health_from(records, now=now)
