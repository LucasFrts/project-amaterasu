"""Append-only JSONL event log per apex — decisions, phase changes, findings,
crash/limit detection. Never rewrites lines; safe to tail with `tail -f`."""
from __future__ import annotations

import json
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from amaterasu.agent.fs_safe import exists_safe
from amaterasu.agent.notify import format_alert, should_desktop_notify
from amaterasu.agent.session import scrub as _scrub_session

HEARTBEAT_INTERVAL = 15.0
CRASH_MULTIPLIER = 2  # crash if last heartbeat is older than this * interval

_UNSET = object()  # sentinel: distinguish "leave host unchanged" from "clear host"

# Finish task 5 (redesign-mcproot.md), moved from `agent/deepseek/mcp_bridge.py`
# (Task 10's controller ruling): the single declared mapping from a critical
# `human_needed` reason to the remedy the UI/operator should apply --
# "credentials" when the credentials modal can answer it (re-login, resolve
# CAPTCHA/2FA, re-capture), "operator" otherwise (an infra/config problem no
# credential fixes). Lives here, not in a DeepSeek-specific module, because
# TWO of its four reasons are raised by provider-agnostic modules
# (`orchestrator.py::_auth_hunt_recover`, `session_refresh.py`) that must
# never import a DeepSeek-specific module just for a telemetry vocabulary.
# `agent/deepseek/mcp_bridge.py` re-exports both names for back-compat
# (`agent/deepseek/provider.py` imports `human_needed_detail` from there).
#
# Statically recovering an arbitrary Python value is unbounded, so the
# invariant is STRUCTURAL, not inferred by a test that scans source: every
# in-process emit site that wants to raise a NEW critical `human_needed`
# reason goes through `human_needed_detail()` below, which raises `KeyError`
# for a reason not declared here -- a lookup failure at the call site, not a
# test that may or may not notice.
HUMAN_NEEDED_REMEDY: dict[str, str] = {
    "arsenal_mcp_required_but_absent": "operator",
    "mcp_bridge_unavailable": "operator",
    # Session/auth reasons (orchestrator.py::_auth_hunt_recover,
    # session_refresh.py) predate this mapping and used to emit raw dicts
    # with no `remedy` key at all, relying only on
    # `agent.tui.widgets.credentials.NOT_CREDENTIALS_REASONS`'s back-compat
    # default. All four are genuinely credentials-answerable (their own
    # `action` text says "run: browser.py up <apex> --login, resolve
    # CAPTCHA/2FA, then capture") -- declared explicitly here now so a
    # FUTURE non-credentials reason can't silently fall through to the same
    # default by accident.
    "no_live_auth_session": "credentials",
    "no_auth_session_registered": "credentials",
    "token_dead": "credentials",
    "cf_headless_refresh_disabled": "credentials",
}


def human_needed_detail(reason: str, **extra) -> dict:
    """Build a critical `human_needed` detail dict for a `reason` declared
    in `HUMAN_NEEDED_REMEDY`. `extra` (e.g. `action=`, `exc=`, `registered=`)
    is merged in verbatim. Raises `KeyError` for a reason this mapping does
    not classify -- the enforcement IS the lookup, not a side test."""
    remedy = HUMAN_NEEDED_REMEDY[reason]
    return {"reason": reason, "severity": "critical", "remedy": remedy, **extra}


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class _ThreadScoped:
    """Descriptor: an EventLog attribute whose value is PER-THREAD, falling back
    to a process-wide default for any thread that never set one.

    Why a descriptor rather than a plain attribute: the four provider modules
    read the agent identity off the EventLog with
    `getattr(event_log, "_current_agent_id", None)` at emit time. A descriptor
    keeps that read site (and every provider signature) completely unchanged
    while making the value thread-isolated, so a wave of concurrent leads can
    no longer overwrite each other's identity.

    The process-wide default is whatever the EventLog's OWNING thread (the thread
    that constructed it — the orchestrator's main thread) last set: a thread that
    never set its own value reads that, so a set made outside any wave keeps the
    `_current_host`-style global semantics, while a set made inside a wave worker
    is authoritative for that worker alone and invisible to its siblings."""

    def __init__(self, name: str):
        self._name = name

    def __get__(self, obj, owner=None):
        if obj is None:
            return self
        v = getattr(obj._tls, self._name, _UNSET)
        return obj._tls_default.get(self._name) if v is _UNSET else v

    def __set__(self, obj, value) -> None:
        setattr(obj._tls, self._name, value)
        if threading.get_ident() == obj._owner_thread:
            obj._tls_default[self._name] = value


class EventLog:
    # Thread-isolated agent identity (see _ThreadScoped). `_current_phase` /
    # `_current_host` stay plain shared attributes on purpose: they are
    # value-identical across a wave (every lead in one wave shares one
    # `sub["host"]`) and the heartbeat thread reads them.
    _current_agent_id = _ThreadScoped("_current_agent_id")
    _current_parent_id = _ThreadScoped("_current_parent_id")

    def __init__(self, apex_dir: Path, *, notifier=None):
        self.path = Path(apex_dir) / "events.jsonl"
        self._notifier = notifier
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._heartbeat_thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._current_phase: str | None = None
        self._current_host: str | None = None
        self._owner_thread = threading.get_ident()
        self._tls = threading.local()
        self._tls_default: dict[str, str | None] = {}
        self._current_agent_id = None
        self._current_parent_id = None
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

        `_current_agent_id`/`_current_parent_id` are set per dispatched lead
        (orchestrator.py's wave worker, inside its own thread, right before it
        hands control to the provider) so `emit_llm_call_start`/`_emit_llm_call`
        can stamp the agent_id that lets the roster's thinking glyph (`◉`)
        appear for an agent entity -- previously only host/phase ever reached
        those events, so `aggregate._h_llm_call_start` resolved agent_ent=None
        for every real run.

        CONTRACT (I1 follow-up, corrected 2026-10-23) -- the agent identity is
        NOT governed by the same rules as `_current_host`:
          * It is THREAD-ISOLATED (`_ThreadScoped`). A set inside a wave worker
            is visible only to that worker, so the `HUNT_WAVE_WIDTH`-wide wave
            (default 4) can no longer collapse every lead's `llm_call*` events
            onto the last writer's agent_id. Races on `_current_host` are
            value-identical (one `sub["host"]` per wave, built in the
            per-subdomain loop) -- races on agent_id are not, which is why
            `_current_host` can stay a plain shared attribute and this cannot.
          * It MUST be cleared when the lead ends (`clear_agent_identity()`, or
            `note_position(agent_id=None, parent=None)`). It is deliberately
            NOT sticky across phases: an identity left set would make
            auth_hunt/strix_exploit/validate/report -- and the next host's
            cve_analyst -- emit `llm_call`s stamped with a long-dead hunt
            agent, which `aggregate._touch` then renders as live and thinking.
            `host` keeps its `_UNSET`-sticky behaviour; the agent identity does
            not."""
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

    def clear_agent_identity(self) -> None:
        """Drop THIS thread's agent identity (agent_id + parent) once the lead
        that owned it is done. Without this, every later phase's provider calls
        (auth_hunt/strix_exploit/validate/report, and the next host's
        cve_analyst) keep emitting `llm_call*` stamped with a finished hunt
        agent, which the TUI aggregator then resurrects as a live, thinking
        entity. `phase`/`host` are untouched -- only the agent identity has a
        lifetime this short."""
        self.note_position(agent_id=None, parent=None)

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
    Missing file returns []; malformed lines are silently skipped.

    Finding 6: a line that parses as valid JSON but is not an object (a
    bare scalar/list, e.g. a hand-edited or torn line that happens to
    read as `"pwn"`, `[1, 2]`, `42`, `null`) is ALSO skipped here, never
    appended -- matching `amaterasu.agent.tui.home.brief`'s own
    `_parse_events`, which already does this. Without it, every reader
    of this function's output that does `.get(...)` on a record (this
    module's own `compute_health_from`, and `tui/picker.py::scan_targets`
    live on the Home-screen path) raises `AttributeError` on that one
    non-dict line -- for `scan_targets`, which scans every target in one
    pass, that aborts the WHOLE Home screen over one torn file in one
    target's directory, not just that target's row."""
    path = Path(events_path)
    if not exists_safe(path):
        return []
    records: list[dict] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(obj, dict):
                records.append(obj)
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
    # Finding 6: `records` is `list[dict]` by this function's own
    # signature, but it is reachable with externally-supplied lists too
    # (a test, or any future caller that does not route through this
    # module's own `parse_events`) -- a non-dict last element (a bare
    # JSON scalar/list that slipped through) must not raise
    # `AttributeError` here, one line above the `detail`-read guard this
    # function already has for the same class of torn/hand-edited input.
    last = last if isinstance(last, dict) else {}
    last_type = last.get("type")

    if last_type == "session_end":
        # `or {}` only substitutes a FALSY detail (None, "", [], 0) -- a
        # torn/hand-edited events.jsonl line can carry a non-dict, truthy
        # detail (a str, a populated list, a nonzero int), which sails
        # through `or {}` untouched and raises `AttributeError` on the
        # `.get()` below. Same degrade-don't-raise shape as
        # `amaterasu.agent.tui.home.brief`'s own `detail` reads.
        d = last.get("detail")
        detail = d if isinstance(d, dict) else {}
        # Both reasons are a clean terminus — the run finished. `budget_exhausted`
        # means ranked leads remain (surfaced via detail.unhunted), NOT a crash.
        return "done" if detail.get("reason") in ("done", "budget_exhausted") else "idle"

    if last_type == "limit_hit":
        return "token-exhausted"

    try:
        age = (now - _parse_ts(last["ts"])).total_seconds()
    except (KeyError, ValueError, TypeError):
        # KeyError: no "ts" key at all. ValueError: a str that doesn't match
        # the expected format. TypeError: a present-but-non-str "ts" (None,
        # a float/int, a list -- `strptime` only accepts str) -- a crashed
        # process can tear a write mid-field just as easily as it can omit
        # one, and this must degrade to "crashed" the same way, never raise
        # out of this classifier.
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
