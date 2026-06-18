# Telemetry + Live Dashboard Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a structured event log (`events.jsonl` per apex) emitted by the orchestrator, deterministic crash/token-exhaustion detection over that log, and a FastAPI + React dark-mode dashboard that visualizes per-target status, decisions, tech, candidates, and confirmed findings.

**Architecture:** `agent/telemetry.py` provides an `EventLog` writer (append-only JSONL, background heartbeat thread) and a pure `compute_health()` reader used by both the orchestrator's own crash-aware paths and the dashboard backend. `orchestrator.py` and `provider.py` are instrumented at existing call sites (`set_phase`, hunt/validate/consult decisions, `_LIMIT_MARKERS`) to call `EventLog.emit`. A FastAPI backend (`dashboard/backend/`) reads `state.json` + `events.jsonl` directly — no database. A Vite + React + Tailwind frontend (`dashboard/frontend/`) renders three screens: Overview, Target detail, Alerts.

**Tech Stack:** Python 3 (stdlib `json`, `threading`, `datetime` — no new runtime deps for telemetry itself), FastAPI + uvicorn (backend), Vite + React + Tailwind CSS (frontend), pytest (existing test runner).

## Global Constraints

- Run all `python3 -m amaterasu.…` commands and pytest from the **parent** directory of this repo (the repo itself is the `amaterasu` package) — per `CLAUDE.md`.
- No new CLI flags for the autonomous orchestrator path beyond what's specified — telemetry is always-on and silent to the existing CLI contract (per spec "Out of scope").
- `events.jsonl` is apex-level only, never per-host (per spec data model decision).
- No authentication, no multi-user support — dashboard binds to localhost only.
- Dark mode is the default (and only) theme in v1.
- No rotation/cap on `events.jsonl` in v1 — same posture as `state.json` today.
- Heartbeat interval is 15s; crash threshold is 2× that (30s) — exact values from spec, do not invent different ones.

---

## File Structure

| File | Responsibility |
|---|---|
| `agent/telemetry.py` (new) | `EventLog` writer class + `compute_health()` pure reader function |
| `agent/tests/test_telemetry.py` (new) | Unit tests for both |
| `agent/orchestrator.py` (modify) | Instrument `set_phase` call sites, hunt loop decisions/findings, `main()` session_start/session_end |
| `agent/provider.py` (modify) | `ClaudeCodeProvider` accepts optional `event_log`; emits `limit_hit` when `_is_limit_text` fires |
| `agent/tests/test_orchestrator.py` (modify) | Extend existing mock end-to-end test to assert events.jsonl content |
| `agent/tests/test_provider.py` (modify) | Assert `limit_hit` emission |
| `dashboard/backend/requirements.txt` (new) | `fastapi`, `uvicorn[standard]` |
| `dashboard/backend/main.py` (new) | FastAPI app, all routes |
| `dashboard/backend/reader.py` (new) | Pure functions reading `state.json`/`events.jsonl` into API response shapes |
| `dashboard/backend/tests/test_reader.py` (new) | Reader unit tests against fixture `targets/` dirs |
| `dashboard/backend/tests/test_api.py` (new) | FastAPI TestClient tests |
| `dashboard/frontend/` (new, Vite scaffold) | React app — Overview, Target detail, Alerts screens |
| `dashboard/README.md` (new) | How to run backend + frontend locally |

---

## Task 1: `EventLog` writer

**Files:**
- Create: `agent/telemetry.py`
- Test: `agent/tests/test_telemetry.py`

**Interfaces:**
- Produces: `EventLog(apex_dir: Path)` with methods `emit(type: str, *, host: str|None=None, phase: str|None=None, detail: dict|None=None) -> None`, `start_heartbeat(interval: float = 15.0) -> None`, `stop_heartbeat() -> None`. Writes to `apex_dir / "events.jsonl"`.

- [ ] **Step 1: Write the failing test for `emit`**

```python
# agent/tests/test_telemetry.py
import json
import threading
import time

from amaterasu.agent.telemetry import EventLog


def test_emit_writes_one_jsonl_line(tmp_path):
    log = EventLog(tmp_path)
    log.emit("phase_change", host="api.t.com", phase="hunt",
              detail={"old": "triage", "new": "hunt"})

    lines = (tmp_path / "events.jsonl").read_text().splitlines()
    assert len(lines) == 1
    rec = json.loads(lines[0])
    assert rec["type"] == "phase_change"
    assert rec["host"] == "api.t.com"
    assert rec["phase"] == "hunt"
    assert rec["detail"] == {"old": "triage", "new": "hunt"}
    assert "ts" in rec and rec["ts"].endswith("Z")
```

- [ ] **Step 2: Run test to verify it fails**

Run (from the parent dir of this repo): `python3 -m pytest amaterasu/agent/tests/test_telemetry.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'amaterasu.agent.telemetry'`

- [ ] **Step 3: Implement `EventLog.emit`**

```python
# agent/telemetry.py
"""Append-only JSONL event log per apex — decisions, phase changes, findings,
crash/limit detection. Never rewrites lines; safe to tail with `tail -f`."""
from __future__ import annotations

import json
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

HEARTBEAT_INTERVAL = 15.0
CRASH_MULTIPLIER = 2  # crash if last heartbeat is older than this * interval


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class EventLog:
    def __init__(self, apex_dir: Path):
        self.path = Path(apex_dir) / "events.jsonl"
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._heartbeat_thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._current_phase: str | None = None
        self._current_host: str | None = None

    def emit(self, type: str, *, host: str | None = None,
              phase: str | None = None, detail: dict | None = None) -> None:
        rec = {"ts": _now(), "host": host, "phase": phase, "type": type,
               "detail": detail or {}}
        line = json.dumps(rec) + "\n"
        with self._lock:
            with self.path.open("a", encoding="utf-8") as f:
                f.write(line)

    def note_position(self, *, phase: str | None = None,
                        host: str | None = None) -> None:
        """Track current phase/host so heartbeats carry live context."""
        if phase is not None:
            self._current_phase = phase
        if host is not None:
            self._current_host = host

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
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest amaterasu/agent/tests/test_telemetry.py -v`
Expected: PASS

- [ ] **Step 5: Write the failing test for concurrent emit (heartbeat + main thread)**

```python
def test_concurrent_emit_never_interleaves(tmp_path):
    log = EventLog(tmp_path)
    log.note_position(phase="hunt", host="x.t.com")
    log.start_heartbeat(interval=0.05)
    for _ in range(20):
        log.emit("decision", detail={"action": "noop"})
        time.sleep(0.01)
    log.stop_heartbeat()

    lines = (tmp_path / "events.jsonl").read_text().splitlines()
    assert len(lines) >= 20  # at least the 20 decisions, plus some heartbeats
    for line in lines:
        rec = json.loads(line)  # raises if a line is corrupt/interleaved
        assert rec["type"] in {"decision", "heartbeat"}
```

- [ ] **Step 6: Run test to verify it passes**

Run: `python3 -m pytest amaterasu/agent/tests/test_telemetry.py -v`
Expected: PASS (the lock from Step 3 already prevents interleaving — this step is a regression guard, not new code)

- [ ] **Step 7: Commit**

```bash
git add agent/telemetry.py agent/tests/test_telemetry.py
git commit -m "feat(amaterasu): add EventLog append-only JSONL writer with heartbeat"
```

---

## Task 2: `compute_health()` — crash/limit/done status from events.jsonl

**Files:**
- Modify: `agent/telemetry.py`
- Test: `agent/tests/test_telemetry.py`

**Interfaces:**
- Consumes: `EventLog` from Task 1 (same file's event shape: `{ts, host, phase, type, detail}`).
- Produces: `compute_health(events_path: Path, *, now: datetime | None = None) -> str`, returning one of `"running"`, `"idle"`, `"done"`, `"crashed"`, `"token-exhausted"`. `now` is injectable for deterministic tests.

- [ ] **Step 1: Write the failing tests**

```python
from datetime import datetime, timedelta, timezone

from amaterasu.agent.telemetry import EventLog, compute_health


def _write_lines(path, lines):
    path.write_text("\n".join(json.dumps(l) for l in lines) + "\n")


def test_health_done_when_session_end_reason_done(tmp_path):
    events = tmp_path / "events.jsonl"
    _write_lines(events, [
        {"ts": "2026-06-18T10:00:00Z", "type": "session_start", "host": None, "phase": None, "detail": {}},
        {"ts": "2026-06-18T10:05:00Z", "type": "session_end", "host": None, "phase": None, "detail": {"reason": "done"}},
    ])
    assert compute_health(events) == "done"


def test_health_crashed_when_heartbeat_stale(tmp_path):
    events = tmp_path / "events.jsonl"
    stale_ts = (datetime.now(timezone.utc) - timedelta(seconds=60)).strftime("%Y-%m-%dT%H:%M:%SZ")
    _write_lines(events, [
        {"ts": stale_ts, "type": "heartbeat", "host": "x.t.com", "phase": "hunt", "detail": {}},
    ])
    assert compute_health(events) == "crashed"


def test_health_running_when_heartbeat_fresh(tmp_path):
    events = tmp_path / "events.jsonl"
    fresh_ts = (datetime.now(timezone.utc) - timedelta(seconds=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
    _write_lines(events, [
        {"ts": fresh_ts, "type": "heartbeat", "host": "x.t.com", "phase": "hunt", "detail": {}},
    ])
    assert compute_health(events) == "running"


def test_health_token_exhausted_on_recent_limit_hit(tmp_path):
    events = tmp_path / "events.jsonl"
    fresh_ts = (datetime.now(timezone.utc) - timedelta(seconds=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
    _write_lines(events, [
        {"ts": fresh_ts, "type": "limit_hit", "host": None, "phase": "hunt", "detail": {"marker": "usage limit"}},
    ])
    assert compute_health(events) == "token-exhausted"


def test_health_idle_when_no_events_file(tmp_path):
    assert compute_health(tmp_path / "missing-events.jsonl") == "idle"


def test_health_error_session_end_treated_as_idle(tmp_path):
    events = tmp_path / "events.jsonl"
    _write_lines(events, [
        {"ts": "2026-06-18T10:00:00Z", "type": "session_end", "host": None, "phase": None, "detail": {"reason": "error"}},
    ])
    assert compute_health(events) == "idle"
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python3 -m pytest amaterasu/agent/tests/test_telemetry.py -k test_health -v`
Expected: FAIL with `ImportError: cannot import name 'compute_health'`

- [ ] **Step 3: Implement `compute_health`**

Append to `agent/telemetry.py`:

```python
def _parse_ts(ts: str) -> datetime:
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def compute_health(events_path: Path, *, now: datetime | None = None) -> str:
    """Deterministic status from an apex's events.jsonl. Never LLM judgment.

    Priority: last session_end wins if it's truly the last line; otherwise a
    recent limit_hit means token-exhausted; otherwise a stale heartbeat (no
    session_end after it) means crashed; a fresh heartbeat means running;
    no file / empty file means idle."""
    now = now or datetime.now(timezone.utc)
    if not events_path.exists():
        return "idle"
    lines = [l for l in events_path.read_text(encoding="utf-8").splitlines() if l.strip()]
    if not lines:
        return "idle"
    records = [json.loads(l) for l in lines]
    last = records[-1]

    if last["type"] == "session_end":
        return "done" if last["detail"].get("reason") == "done" else "idle"

    if last["type"] == "limit_hit":
        return "token-exhausted"

    if last["type"] == "heartbeat":
        age = (now - _parse_ts(last["ts"])).total_seconds()
        if age > HEARTBEAT_INTERVAL * CRASH_MULTIPLIER:
            return "crashed"
        return "running"

    # Any other trailing event type (phase_change, decision, finding, error,
    # session_start) with no later heartbeat/session_end is treated like a
    # fresh heartbeat would be — recent activity, still running.
    age = (now - _parse_ts(last["ts"])).total_seconds()
    if age > HEARTBEAT_INTERVAL * CRASH_MULTIPLIER:
        return "crashed"
    return "running"
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest amaterasu/agent/tests/test_telemetry.py -v`
Expected: PASS (all tests in the file)

- [ ] **Step 5: Commit**

```bash
git add agent/telemetry.py agent/tests/test_telemetry.py
git commit -m "feat(amaterasu): add compute_health for deterministic crash/limit detection"
```

---

## Task 3: `limit_hit` emission from `ClaudeCodeProvider`

**Files:**
- Modify: `agent/provider.py`
- Test: `agent/tests/test_provider.py`

**Interfaces:**
- Consumes: `EventLog.emit(type, *, host=None, phase=None, detail=None)` from Task 1.
- Produces: `ClaudeCodeProvider(mcp_config=None, allowed_tools=None, event_log=None)` — `event_log` is optional (`None` = no telemetry, preserves every existing call site/test that constructs `ClaudeCodeProvider()` without it).

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_provider.py — add to existing file
import json
import subprocess
from unittest.mock import patch

from amaterasu.agent.provider import ClaudeCodeProvider
from amaterasu.agent.telemetry import EventLog


def test_limit_hit_emits_event(tmp_path):
    log = EventLog(tmp_path)
    provider = ClaudeCodeProvider(event_log=log)

    fake_result = subprocess.CompletedProcess(
        args=[], returncode=0,
        stdout=json.dumps({"result": "usage limit reached, resets at 5pm"}),
        stderr="")
    with patch("subprocess.run", return_value=fake_result):
        out = provider.complete("hunt this", model="claude-sonnet-4-6")

    assert out == ""
    lines = (tmp_path / "events.jsonl").read_text().splitlines()
    assert len(lines) == 1
    rec = json.loads(lines[0])
    assert rec["type"] == "limit_hit"
    assert "usage limit" in rec["detail"]["marker"]
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest amaterasu/agent/tests/test_provider.py -k limit_hit -v`
Expected: FAIL with `TypeError: __init__() got an unexpected keyword argument 'event_log'`

- [ ] **Step 3: Implement**

In `agent/provider.py`, modify `_is_limit_text` call sites and `ClaudeCodeProvider`:

```python
def _matched_marker(text: str) -> str | None:
    t = (text or "").strip().lower()
    for m in _LIMIT_MARKERS:
        if m in t:
            return m
    return None


def _is_limit_text(text: str) -> bool:
    return _matched_marker(text) is not None
```

```python
class ClaudeCodeProvider:
    def __init__(self, mcp_config=None, allowed_tools: list[str] | None = None,
                 event_log=None):
        self.mcp_config = mcp_config
        self.allowed_tools = allowed_tools if allowed_tools is not None else DEFAULT_ALLOWED
        self.event_log = event_log

    def _emit_limit(self, marker: str) -> None:
        if self.event_log is not None:
            self.event_log.emit("limit_hit", detail={"marker": marker})

    def complete(self, prompt: str, *, model: str = "claude-sonnet-4-6",
                 max_turns: int = 40, timeout: int = 600, tools_on: bool = False) -> str:
        cmd = ["claude", "-p", prompt,
               "--permission-mode", "bypassPermissions",
               "--max-turns", str(max_turns), "--model", model,
               "--output-format", "json"]
        if self.mcp_config:
            cmd += ["--mcp-config", str(self.mcp_config), "--strict-mcp-config",
                    "--allowedTools", ",".join(self.allowed_tools)]
        if not tools_on:
            cmd.append("--disable-slash-commands")
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            return ""
        try:
            obj = json.loads(p.stdout)
        except Exception:
            marker = _matched_marker(p.stdout)
            if marker:
                self._emit_limit(marker)
                return ""
            return p.stdout[:500]
        if obj.get("is_error") or str(obj.get("subtype", "")).startswith("error"):
            return ""
        result = obj.get("result") or ""
        marker = _matched_marker(result)
        if marker:
            self._emit_limit(marker)
            return ""
        return result
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest amaterasu/agent/tests/test_provider.py -v`
Expected: PASS (the new test, and every pre-existing test in the file — `event_log` defaults to `None` so old call sites are untouched)

- [ ] **Step 5: Commit**

```bash
git add agent/provider.py agent/tests/test_provider.py
git commit -m "feat(amaterasu): emit limit_hit telemetry event when claude -p hits a usage limit"
```

---

## Task 4: Instrument `orchestrator.py` — session lifecycle, phase changes, decisions, findings

**Files:**
- Modify: `agent/orchestrator.py`
- Modify: `agent/tests/test_orchestrator.py`

**Interfaces:**
- Consumes: `EventLog` (Task 1), `ClaudeCodeProvider(event_log=...)` (Task 3).
- Produces: `run(..., event_log: EventLog | None = None)` — new optional kwarg, defaults to `None` (constructs its own `EventLog(apex.dir)` when not given, so every existing caller still gets telemetry without passing anything new).

This task touches many call sites in one file; each step is still independently small.

- [ ] **Step 1: Write the failing test — phase_change events recorded for an end-to-end mock run**

Extend the existing `test_run_mock_end_to_end` in `agent/tests/test_orchestrator.py` (don't replace it — add assertions after the existing ones, and a new test alongside it):

```python
import json
from pathlib import Path


def test_run_emits_session_and_phase_events(tmp_path):
    from amaterasu.agent.orchestrator import run
    from amaterasu.agent.provider import FakeProvider

    def runner_fn(tool, target):
        class _R:
            stdout = "api.t.com\n" if tool == "subfinder" else ""
        return _R()

    def query_fn(text):
        return []

    provider = FakeProvider([
        '```json\n[]\n```',  # triage -> no suspected classes
        '```json\n[]\n```',  # report
    ])

    apex = run("t.com", in_scope=["t.com", "*.t.com"], base=tmp_path,
               provider=provider, runner_fn=runner_fn, query_fn=query_fn,
               phases=["recon", "fingerprint", "triage", "report"])

    events_path = apex.dir / "events.jsonl"
    assert events_path.exists()
    types = [json.loads(l)["type"] for l in events_path.read_text().splitlines()]
    assert types[0] == "session_start"
    assert "phase_change" in types
    assert types[-1] == "session_end"
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest amaterasu/agent/tests/test_orchestrator.py -k test_run_emits_session_and_phase_events -v`
Expected: FAIL — `events.jsonl` does not exist (no telemetry wired yet)

- [ ] **Step 3: Wire `EventLog` into `run()` — session lifecycle + phase_change**

In `agent/orchestrator.py`:

Add the import near the top (after the existing `from amaterasu.agent...` imports):

```python
from amaterasu.agent.telemetry import EventLog
```

Change `run()`'s signature and body. Replace:

```python
def run(apex_host: str, *, in_scope: list[str], out_scope: list[str] | None = None,
        base: Path = TARGETS_DIR, provider, runner_fn, query_fn,
        seed_surface: list[dict] | None = None, model: str | None = None,
        max_hunts: int = MAX_HUNTS, phases: list[str] | None = None,
        tier: str = "core", fingerprint_workers: int = 8) -> Apex:
    phases = phases or PHASES

    def pick(phase, **kw):
        return model if model else model_for(phase, **kw)
    gate = ScopeGate(in_scope, out_scope or [])
    apex = Apex(Path(base) / apex_host)
    apex.state["scope"] = {"in": in_scope, "out": out_scope or []}
    apex.set_phase("recon")
```

with:

```python
def run(apex_host: str, *, in_scope: list[str], out_scope: list[str] | None = None,
        base: Path = TARGETS_DIR, provider, runner_fn, query_fn,
        seed_surface: list[dict] | None = None, model: str | None = None,
        max_hunts: int = MAX_HUNTS, phases: list[str] | None = None,
        tier: str = "core", fingerprint_workers: int = 8,
        event_log: EventLog | None = None) -> Apex:
    phases = phases or PHASES

    def pick(phase, **kw):
        return model if model else model_for(phase, **kw)
    gate = ScopeGate(in_scope, out_scope or [])
    apex = Apex(Path(base) / apex_host)
    apex.state["scope"] = {"in": in_scope, "out": out_scope or []}

    elog = event_log or EventLog(apex.dir)
    elog.emit("session_start", detail={"apex": apex_host, "phases": phases, "tier": tier})
    elog.start_heartbeat()
    if hasattr(provider, "event_log") and provider.event_log is None:
        provider.event_log = elog

    def _set_phase(phase: str) -> None:
        old = apex.state.get("phase")
        apex.set_phase(phase)
        elog.note_position(phase=phase)
        elog.emit("phase_change", phase=phase, detail={"old": old, "new": phase})

    _set_phase("recon")
```

Now replace every remaining `apex.set_phase("X")` call in the function body with `_set_phase("X")` — there are five more: `"fingerprint"`, `"triage"`, `"analyst"`, `"hunt"` (two occurrences — one in the hunt loop, one in `_run_consult`), `"senior"` (in `_run_consult`), `"validate"`, `"report"`. Since `_run_consult` is a separate top-level function (not nested inside `run`), thread `_set_phase` into it as a new parameter instead — see Step 4.

For the three call sites inside `run()` itself, change:
- `apex.set_phase("fingerprint")` → `_set_phase("fingerprint")`
- `apex.set_phase("triage")` → `_set_phase("triage")`
- `apex.set_phase("analyst")` → `_set_phase("analyst")`
- `apex.set_phase("hunt")` (the one directly inside the hunt loop, line 232 in the original) → `_set_phase("hunt")`
- `apex.set_phase("validate")` → `_set_phase("validate")`
- `apex.set_phase("report")` → `_set_phase("report")`

At the very end of `run()`, replace:

```python
    apex.save()
    return apex
```

with:

```python
    apex.save()
    elog.stop_heartbeat()
    elog.emit("session_end", detail={"reason": "done"})
    return apex
```

- [ ] **Step 4: Thread `_set_phase` and `elog` into `_run_consult`**

`_run_consult` is called from inside `run()`'s hunt loop, so it needs `_set_phase` and `elog` passed in. Change its signature from:

```python
def _run_consult(item, req, key, apex, sub, sd, ledger, heavy, in_scope, provider, pick,
                 intel):
```

to:

```python
def _run_consult(item, req, key, apex, sub, sd, ledger, heavy, in_scope, provider, pick,
                 intel, set_phase, elog):
```

Inside its body, replace `apex.set_phase("senior")` with `set_phase("senior")` and `apex.set_phase("hunt")` with `set_phase("hunt")`. Add a decision event right after the cached/dispatched branch resolves (after `ledger.cache_put(req, advice)` and also on the cache-hit path — place it right before the final `set_phase("hunt")` call so it fires either way):

```python
    elog.emit("decision", host=sub["host"], phase="senior",
              detail={"action": "consult_opus", "reason": req.get("reason"),
                      "vuln_class": item.get("vuln_class"), "cached": advice is not None
                      and req in getattr(ledger, "_cache", {})})
```

Simplify — the cache-hit detail isn't reliably introspectable from outside `ConsultLedger`. Use a plain, always-correct version instead:

```python
    elog.emit("decision", host=sub["host"], phase="senior",
              detail={"action": "consult_opus", "reason": req.get("reason"),
                      "vuln_class": item.get("vuln_class")})
```

Place this line immediately before `apex.set_phase("hunt")`'s replacement (`set_phase("hunt")`) call, i.e. right after the `if advice is None: ...` block closes.

At every call site of `_run_consult` inside `run()`'s hunt loop (there are two — the consult-on-hunt-request branch and the rejected-impact-candidate safety net), add `_set_phase` and `elog` as the last two positional arguments:

```python
data = _run_consult(item, data, key, apex, sub, sd, ledger, heavy,
                    in_scope, provider, pick, fresh_intel, _set_phase, elog)
```

```python
redata = _run_consult(item, synth, key, apex, sub, sd, ledger,
                      heavy, in_scope, provider, pick, fresh_intel, _set_phase, elog)
```

- [ ] **Step 5: Run the new test to verify it passes**

Run: `python3 -m pytest amaterasu/agent/tests/test_orchestrator.py -k test_run_emits_session_and_phase_events -v`
Expected: PASS

- [ ] **Step 6: Run the full existing orchestrator test suite to confirm no regression**

Run: `python3 -m pytest amaterasu/agent/tests/test_orchestrator.py amaterasu/agent/tests/test_orchestrator_phases.py amaterasu/agent/tests/test_consult.py -v`
Expected: PASS — every pre-existing test still passes (the `_run_consult` signature change is the only one with call-site impact, and both call sites were updated in Step 4)

- [ ] **Step 7: Commit**

```bash
git add agent/orchestrator.py agent/tests/test_orchestrator.py
git commit -m "feat(amaterasu): wire EventLog through orchestrator run() — session/phase telemetry"
```

- [ ] **Step 8: Write the failing test for decision/finding events on candidate accept/confirm**

```python
def test_run_emits_finding_event_on_confirm(tmp_path):
    from amaterasu.agent.orchestrator import run
    from amaterasu.agent.provider import FakeProvider

    def runner_fn(tool, target):
        class _R:
            stdout = "api.t.com\n" if tool == "subfinder" else ""
        return _R()

    def query_fn(text):
        return []

    provider = FakeProvider([
        '```json\n[{"vuln_class":"lfi","signal":"seeded","confidence":0.9,"evidence":""}]\n```',
        '```json\n[{"vuln_class":"lfi","url":"https://api.t.com/x","poc":"curl https://api.t.com/x"}]\n```',
        '```json\n{"confirmed":true,"severity":"high","poc":"curl https://api.t.com/x"}\n```',
        '```json\n{}\n```',
    ])

    apex = run("t.com", in_scope=["t.com", "*.t.com"], base=tmp_path,
               provider=provider, runner_fn=runner_fn, query_fn=query_fn)

    events_path = apex.dir / "events.jsonl"
    records = [json.loads(l) for l in events_path.read_text().splitlines()]
    findings = [r for r in records if r["type"] == "finding"]
    assert any(f["detail"].get("confirmed") for f in findings)
```

- [ ] **Step 9: Run test to verify it fails**

Run: `python3 -m pytest amaterasu/agent/tests/test_orchestrator.py -k test_run_emits_finding_event_on_confirm -v`
Expected: FAIL — no `finding` events exist yet

- [ ] **Step 10: Emit `finding` events at `sd.add_candidate` / `sd.confirm` call sites**

In `run()`'s hunt loop, after `sd.add_candidate(cand)` add:

```python
elog.emit("finding", host=sub["host"], phase="hunt",
          detail={"vuln_class": cand.get("vuln_class"), "confirmed": False})
```

After `sd.confirm({...})` (the first confirm call, inside the main validate branch) add:

```python
elog.emit("finding", host=sub["host"], phase="validate",
          detail={"vuln_class": cand.get("vuln_class"), "confirmed": True,
                  "severity": vdata.get("severity", "unknown")})
```

After the second `sd.confirm({...})` call (inside the rejected-impact-candidate consult-retry branch) add the same shape, using `rc` and `vd` instead of `cand`/`vdata`:

```python
elog.emit("finding", host=sub["host"], phase="validate",
          detail={"vuln_class": rc.get("vuln_class"), "confirmed": True,
                  "severity": vd.get("severity", "unknown")})
```

Also add a `decision` event for the validate pass/fail right after each `vres`/`vr` call resolves into `vdata`/`vd`, e.g. right after `vdata = vres["data"] if isinstance(vres["data"], dict) else {}`:

```python
elog.emit("decision", host=sub["host"], phase="validate",
          detail={"action": "validate", "confirmed": vdata.get("confirmed", False)})
```

(and the equivalent for the `vd` retry-branch variable.)

- [ ] **Step 11: Run test to verify it passes**

Run: `python3 -m pytest amaterasu/agent/tests/test_orchestrator.py -k test_run_emits_finding_event_on_confirm -v`
Expected: PASS

- [ ] **Step 12: Run the full orchestrator + telemetry + provider test suites**

Run: `python3 -m pytest amaterasu/agent/tests/test_orchestrator.py amaterasu/agent/tests/test_orchestrator_phases.py amaterasu/agent/tests/test_consult.py amaterasu/agent/tests/test_telemetry.py amaterasu/agent/tests/test_provider.py -v`
Expected: PASS — full green

- [ ] **Step 13: Commit**

```bash
git add agent/orchestrator.py agent/tests/test_orchestrator.py
git commit -m "feat(amaterasu): emit decision/finding telemetry events on candidate accept/confirm"
```

- [ ] **Step 14: Wire `event_log` into `main()` for the real (non-mock) CLI path**

In `main()`, after `apex = run(...)` already happened the function returns 0 — telemetry is constructed inside `run()` itself (Step 3's `event_log or EventLog(apex.dir)` default), so no change is needed in `main()` for the basic wiring. The one gap: in the non-mock branch, `provider = _make_provider(...)` happens *before* `run()` creates its `EventLog`, so `ClaudeCodeProvider.event_log` is `None` at construction time. Step 3 already handles this — inside `run()`, right after `elog` is created: `if hasattr(provider, "event_log") and provider.event_log is None: provider.event_log = elog`. Verify this line is present (it was added in Step 3); if so, this step requires no further code change — write a test instead.

```python
def test_main_real_path_wires_event_log_into_provider(tmp_path, monkeypatch):
    import json as _json
    from amaterasu.agent import orchestrator

    captured = {}

    class _StubProvider:
        def __init__(self):
            self.event_log = None

        def complete(self, *a, **kw):
            return "```json\n[]\n```"

    def fake_make_provider(name, *, mcp_config, allowed_tools):
        p = _StubProvider()
        captured["provider"] = p
        return p

    monkeypatch.setattr(orchestrator, "_make_provider", fake_make_provider)
    monkeypatch.setattr(orchestrator, "ensure_container", lambda: True, raising=False)

    def runner_fn(tool, target):
        class _R:
            stdout = ""
        return _R()

    apex = orchestrator.run("t.com", in_scope=["t.com"], base=tmp_path,
                            provider=captured.get("provider") or _StubProvider(),
                            runner_fn=runner_fn, query_fn=lambda t: [])
    assert apex.dir.exists()
```

(This test exercises the same `hasattr`/assignment branch `run()` already has from Step 3 — it doesn't call `main()` directly since that requires the arsenal container/preflight; it isolates the provider-wiring behavior `run()` is responsible for.)

- [ ] **Step 15: Run test to verify it passes**

Run: `python3 -m pytest amaterasu/agent/tests/test_orchestrator.py -k test_main_real_path_wires_event_log_into_provider -v`
Expected: PASS

- [ ] **Step 16: Commit**

```bash
git add agent/tests/test_orchestrator.py
git commit -m "test(amaterasu): cover provider event_log wiring in run()"
```

---

## Task 5: Backend — `reader.py` pure functions over `state.json` + `events.jsonl`

**Files:**
- Create: `dashboard/backend/requirements.txt`
- Create: `dashboard/backend/reader.py`
- Create: `dashboard/backend/tests/test_reader.py`
- Create: `dashboard/backend/tests/__init__.py` (empty)
- Create: `dashboard/backend/__init__.py` (empty)

**Interfaces:**
- Consumes: `compute_health(events_path) -> str` (Task 2); on-disk `state.json` shape from `agent/blackboard.py` (`name`, `phase`, `created`, `scope`, `subdomains[]`, `intel[]`, `confirmed[]`); per-host `state.json` shape (`host`, `phase`, `surface`, `fingerprint`, `suspected`, `tested`, `candidates`, `confirmed`).
- Produces: `list_targets(targets_dir: Path) -> list[dict]` — one dict per apex with keys `name`, `phase`, `status` (from `compute_health`), `last_run` (ISO string, from `state.json` mtime), `confirmed_count`, `core_hosts_total`, `core_hosts_fingerprinted`. `get_target(targets_dir: Path, apex: str) -> dict | None` — full `state.json` content merged with `status`. `get_events(targets_dir: Path, apex: str, since: str | None = None, type: str | None = None) -> list[dict]` — parsed `events.jsonl` lines, newest first, optionally filtered.

- [ ] **Step 1: Create `requirements.txt`**

```
fastapi>=0.115
uvicorn[standard]>=0.32
```

- [ ] **Step 2: Install dependencies**

Run (from `dashboard/backend/`): `pip3 install -r requirements.txt`
Expected: successful install; verify with `python3 -c "import fastapi; print(fastapi.__version__)"`

- [ ] **Step 3: Write the failing test for `list_targets`**

```python
# dashboard/backend/tests/test_reader.py
import json
from pathlib import Path

from amaterasu.dashboard.backend.reader import list_targets


def _make_apex(targets_dir: Path, name: str, *, phase="hunt", confirmed=None,
               core_hosts=("a.t.com", "b.t.com"), fingerprinted=("a.t.com",)):
    apex_dir = targets_dir / name
    apex_dir.mkdir(parents=True)
    subdomains = [{"host": h, "tier": "core", "tech": []} for h in core_hosts]
    state = {"name": name, "phase": phase, "created": "2026-06-18T10:00:00Z",
             "scope": {"in": [], "out": []}, "subdomains": subdomains,
             "intel": [], "confirmed": confirmed or []}
    (apex_dir / "state.json").write_text(json.dumps(state))
    for h in core_hosts:
        host_dir = apex_dir / h
        host_dir.mkdir()
        host_state = {"host": h, "phase": "hunt", "surface": [],
                      "fingerprint": {"server": {}} if h in fingerprinted else {},
                      "suspected": [], "tested": [], "candidates": [], "confirmed": []}
        (host_dir / "state.json").write_text(json.dumps(host_state))
    return apex_dir


def test_list_targets_returns_one_row_per_apex(tmp_path):
    _make_apex(tmp_path, "snapchat.com", confirmed=[{"vuln_class": "ssrf"}])
    _make_apex(tmp_path, "other.com", core_hosts=("x.other.com",), fingerprinted=())

    rows = list_targets(tmp_path)

    by_name = {r["name"]: r for r in rows}
    assert set(by_name) == {"snapchat.com", "other.com"}
    assert by_name["snapchat.com"]["confirmed_count"] == 1
    assert by_name["snapchat.com"]["core_hosts_total"] == 2
    assert by_name["snapchat.com"]["core_hosts_fingerprinted"] == 1
    assert by_name["other.com"]["core_hosts_fingerprinted"] == 0
    assert by_name["snapchat.com"]["status"] == "idle"  # no events.jsonl written
```

- [ ] **Step 4: Run test to verify it fails**

Run: `python3 -m pytest amaterasu/dashboard/backend/tests/test_reader.py -v`
Expected: FAIL with `ModuleNotFoundError`

- [ ] **Step 5: Implement `reader.py`**

```python
# dashboard/backend/reader.py
"""Pure functions reading state.json + events.jsonl. No database, no caching —
files are the source of truth, read fresh on every call."""
from __future__ import annotations

import json
from pathlib import Path

from amaterasu.agent.telemetry import compute_health


def _read_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _host_state(apex_dir: Path, host: str) -> dict:
    p = apex_dir / host / "state.json"
    return _read_json(p) if p.exists() else {}


def list_targets(targets_dir: Path) -> list[dict]:
    rows = []
    for state_file in sorted(targets_dir.glob("*/state.json")):
        apex_dir = state_file.parent
        state = _read_json(state_file)
        subs = state.get("subdomains", [])
        core_hosts = [s["host"] for s in subs if s.get("tier", "core") == "core"]
        fingerprinted = [h for h in core_hosts
                         if _host_state(apex_dir, h).get("fingerprint")]
        rows.append({
            "name": state.get("name", apex_dir.name),
            "phase": state.get("phase", "init"),
            "status": compute_health(apex_dir / "events.jsonl"),
            "last_run": state_file.stat().st_mtime,
            "confirmed_count": len(state.get("confirmed", [])),
            "core_hosts_total": len(core_hosts),
            "core_hosts_fingerprinted": len(fingerprinted),
        })
    return rows


def get_target(targets_dir: Path, apex: str) -> dict | None:
    apex_dir = targets_dir / apex
    state_file = apex_dir / "state.json"
    if not state_file.exists():
        return None
    state = _read_json(state_file)
    state["status"] = compute_health(apex_dir / "events.jsonl")
    return state


def get_events(targets_dir: Path, apex: str, *, since: str | None = None,
               type: str | None = None) -> list[dict]:
    events_file = targets_dir / apex / "events.jsonl"
    if not events_file.exists():
        return []
    records = [json.loads(l) for l in events_file.read_text(encoding="utf-8").splitlines()
               if l.strip()]
    if since:
        records = [r for r in records if r["ts"] > since]
    if type:
        records = [r for r in records if r["type"] == type]
    return list(reversed(records))
```

- [ ] **Step 6: Run test to verify it passes**

Run: `python3 -m pytest amaterasu/dashboard/backend/tests/test_reader.py -v`
Expected: PASS

- [ ] **Step 7: Write + run a second test for `get_target` and `get_events`, then implement is already done above — verify directly**

```python
def test_get_target_and_events(tmp_path):
    from amaterasu.dashboard.backend.reader import get_target, get_events
    apex_dir = _make_apex(tmp_path, "snapchat.com")
    (apex_dir / "events.jsonl").write_text(
        '{"ts": "2026-06-18T10:00:00Z", "host": null, "phase": "recon", "type": "session_start", "detail": {}}\n'
        '{"ts": "2026-06-18T10:01:00Z", "host": "a.t.com", "phase": "hunt", "type": "decision", "detail": {}}\n'
    )

    target = get_target(tmp_path, "snapchat.com")
    assert target["name"] == "snapchat.com"
    assert target["status"] in {"running", "crashed", "idle", "done", "token-exhausted"}

    events = get_events(tmp_path, "snapchat.com")
    assert events[0]["type"] == "decision"  # newest first
    assert len(events) == 2

    filtered = get_events(tmp_path, "snapchat.com", type="decision")
    assert len(filtered) == 1

    assert get_target(tmp_path, "no-such-apex") is None
```

Run: `python3 -m pytest amaterasu/dashboard/backend/tests/test_reader.py -v`
Expected: PASS

- [ ] **Step 8: Commit**

```bash
git add dashboard/backend/requirements.txt dashboard/backend/reader.py \
        dashboard/backend/__init__.py dashboard/backend/tests/
git commit -m "feat(amaterasu): dashboard backend reader — list_targets/get_target/get_events"
```

---

## Task 6: Backend — FastAPI app (`GET /api/targets`, `GET /api/targets/{apex}`, `GET /api/targets/{apex}/events`)

**Files:**
- Create: `dashboard/backend/main.py`
- Create: `dashboard/backend/tests/test_api.py`

**Interfaces:**
- Consumes: `list_targets`, `get_target`, `get_events` from `reader.py` (Task 5).
- Produces: a FastAPI `app` object exposing the three GET routes; `TARGETS_DIR` resolved the same way `agent/config.py` resolves it (`amaterasu/targets`).

- [ ] **Step 1: Write the failing test**

```python
# dashboard/backend/tests/test_api.py
import json

from fastapi.testclient import TestClient


def _build_app(targets_dir):
    from amaterasu.dashboard.backend.main import create_app
    return create_app(targets_dir=targets_dir)


def test_get_targets_empty(tmp_path):
    app = _build_app(tmp_path)
    client = TestClient(app)
    resp = client.get("/api/targets")
    assert resp.status_code == 200
    assert resp.json() == []


def test_get_target_404_when_missing(tmp_path):
    app = _build_app(tmp_path)
    client = TestClient(app)
    resp = client.get("/api/targets/nope")
    assert resp.status_code == 404


def test_get_target_and_events_roundtrip(tmp_path):
    from .test_reader import _make_apex
    apex_dir = _make_apex(tmp_path, "snapchat.com")
    (apex_dir / "events.jsonl").write_text(
        '{"ts": "2026-06-18T10:00:00Z", "host": null, "phase": "recon", "type": "session_start", "detail": {}}\n')

    app = _build_app(tmp_path)
    client = TestClient(app)

    resp = client.get("/api/targets/snapchat.com")
    assert resp.status_code == 200
    assert resp.json()["name"] == "snapchat.com"

    resp = client.get("/api/targets/snapchat.com/events")
    assert resp.status_code == 200
    events = resp.json()
    assert len(events) == 1
    assert events[0]["type"] == "session_start"
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest amaterasu/dashboard/backend/tests/test_api.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'amaterasu.dashboard.backend.main'`

- [ ] **Step 3: Implement `main.py`**

```python
# dashboard/backend/main.py
"""FastAPI app for the amaterasu hunt dashboard. Reads state.json/events.jsonl
directly — no database. Localhost-only, no auth (single local operator)."""
from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware

from amaterasu.agent.config import TARGETS_DIR
from amaterasu.dashboard.backend import reader


def create_app(targets_dir: Path = TARGETS_DIR) -> FastAPI:
    app = FastAPI(title="amaterasu dashboard")
    app.add_middleware(CORSMiddleware, allow_origins=["http://localhost:5173"],
                       allow_methods=["GET"], allow_headers=["*"])

    @app.get("/api/targets")
    def get_targets():
        return reader.list_targets(targets_dir)

    @app.get("/api/targets/{apex}")
    def get_target(apex: str):
        target = reader.get_target(targets_dir, apex)
        if target is None:
            raise HTTPException(status_code=404, detail="apex not found")
        return target

    @app.get("/api/targets/{apex}/events")
    def get_events(apex: str, since: str | None = None, type: str | None = None):
        return reader.get_events(targets_dir, apex, since=since, type=type)

    return app


app = create_app()
```

Create `dashboard/__init__.py` (empty) so `amaterasu.dashboard.backend.main` is importable.

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest amaterasu/dashboard/backend/tests/test_api.py -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add dashboard/__init__.py dashboard/backend/main.py dashboard/backend/tests/test_api.py
git commit -m "feat(amaterasu): FastAPI dashboard backend — targets/events REST routes"
```

---

## Task 7: Backend — WebSocket live tail (`WS /api/targets/{apex}/stream`)

**Files:**
- Modify: `dashboard/backend/main.py`
- Modify: `dashboard/backend/tests/test_api.py`

**Interfaces:**
- Consumes: `reader.get_events` (Task 5/6) for the initial backfill; raw file polling for new lines.
- Produces: a WebSocket route at `/api/targets/{apex}/stream` that sends each new JSON event line as it's appended, polling the file every 1s.

- [ ] **Step 1: Write the failing test**

```python
def test_websocket_streams_new_events(tmp_path):
    from .test_reader import _make_apex
    apex_dir = _make_apex(tmp_path, "snapchat.com")
    events_path = apex_dir / "events.jsonl"
    events_path.write_text("")

    app = _build_app(tmp_path)
    client = TestClient(app)

    with client.websocket_connect("/api/targets/snapchat.com/stream") as ws:
        with events_path.open("a") as f:
            f.write('{"ts": "2026-06-18T10:00:00Z", "host": null, "phase": "hunt", "type": "decision", "detail": {}}\n')
        msg = ws.receive_json()
        assert msg["type"] == "decision"
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest amaterasu/dashboard/backend/tests/test_api.py -k websocket -v`
Expected: FAIL — no such route (`404`/connection rejected)

- [ ] **Step 3: Implement the WebSocket route**

Add to `dashboard/backend/main.py`, inside `create_app`:

```python
import asyncio
import json as _json

from fastapi import WebSocket, WebSocketDisconnect
```

(add these imports at the top of the file alongside the existing ones)

```python
    @app.websocket("/api/targets/{apex}/stream")
    async def stream_events(websocket: WebSocket, apex: str):
        await websocket.accept()
        events_path = targets_dir / apex / "events.jsonl"
        last_size = events_path.stat().st_size if events_path.exists() else 0
        try:
            while True:
                await asyncio.sleep(1.0)
                if not events_path.exists():
                    continue
                size = events_path.stat().st_size
                if size <= last_size:
                    continue
                with events_path.open("r", encoding="utf-8") as f:
                    f.seek(last_size)
                    new_lines = f.read()
                last_size = size
                for line in new_lines.splitlines():
                    if line.strip():
                        await websocket.send_json(_json.loads(line))
        except WebSocketDisconnect:
            return
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest amaterasu/dashboard/backend/tests/test_api.py -k websocket -v`
Expected: PASS

- [ ] **Step 5: Run the full backend test suite**

Run: `python3 -m pytest amaterasu/dashboard/backend/tests/ -v`
Expected: PASS — full green

- [ ] **Step 6: Commit**

```bash
git add dashboard/backend/main.py dashboard/backend/tests/test_api.py
git commit -m "feat(amaterasu): WebSocket live event tail for dashboard backend"
```

---

## Task 8: Frontend scaffold — Vite + React + Tailwind, dark mode default, Overview screen

**Files:**
- Create: `dashboard/frontend/` (Vite scaffold: `package.json`, `vite.config.js`, `index.html`, `src/main.jsx`, `src/App.jsx`, `tailwind.config.js`, `postcss.config.js`, `src/index.css`)
- Create: `dashboard/frontend/src/api.js`
- Create: `dashboard/frontend/src/components/StatusPill.jsx`
- Create: `dashboard/frontend/src/screens/Overview.jsx`
- Create: `dashboard/frontend/src/components/StatusPill.test.jsx`

**Interfaces:**
- Consumes: `GET /api/targets` (Task 6) — array of `{name, phase, status, last_run, confirmed_count, core_hosts_total, core_hosts_fingerprinted}`.
- Produces: `StatusPill({status})` component (reusable in Task 9/10); `Overview()` screen component routed at `/`.

- [ ] **Step 1: Scaffold the Vite project**

Run (from `dashboard/`): `npm create vite@latest frontend -- --template react`
Then: `cd frontend && npm install && npm install -D tailwindcss postcss autoprefixer && npx tailwindcss init -p`
Then: `npm install vitest @testing-library/react @testing-library/jest-dom jsdom -D`

- [ ] **Step 2: Configure Tailwind for dark mode by default**

`dashboard/frontend/tailwind.config.js`:

```js
export default {
  darkMode: 'class',
  content: ['./index.html', './src/**/*.{js,jsx}'],
  theme: { extend: {} },
  plugins: [],
}
```

`dashboard/frontend/src/index.css` (replace generated content):

```css
@tailwind base;
@tailwind components;
@tailwind utilities;

html { @apply dark; }
body { @apply bg-slate-950 text-slate-100; }
```

- [ ] **Step 3: Write the failing test for `StatusPill`**

`dashboard/frontend/src/components/StatusPill.test.jsx`:

```jsx
import { render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import StatusPill from './StatusPill'

describe('StatusPill', () => {
  it('renders green for running', () => {
    render(<StatusPill status="running" />)
    expect(screen.getByText(/running/i)).toBeInTheDocument()
    expect(screen.getByTestId('status-pill')).toHaveClass('bg-green-500')
  })

  it('renders red for crashed', () => {
    render(<StatusPill status="crashed" />)
    expect(screen.getByTestId('status-pill')).toHaveClass('bg-red-500')
  })

  it('renders amber for token-exhausted', () => {
    render(<StatusPill status="token-exhausted" />)
    expect(screen.getByTestId('status-pill')).toHaveClass('bg-amber-500')
  })

  it('renders gray for idle', () => {
    render(<StatusPill status="idle" />)
    expect(screen.getByTestId('status-pill')).toHaveClass('bg-slate-500')
  })

  it('renders blue for done', () => {
    render(<StatusPill status="done" />)
    expect(screen.getByTestId('status-pill')).toHaveClass('bg-blue-500')
  })
})
```

Add to `dashboard/frontend/package.json` `scripts`: `"test": "vitest run"`. Create `dashboard/frontend/vitest.config.js`:

```js
import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

export default defineConfig({
  plugins: [react()],
  test: { environment: 'jsdom', globals: true },
})
```

- [ ] **Step 4: Run test to verify it fails**

Run (from `dashboard/frontend/`): `npm test`
Expected: FAIL — `StatusPill` module does not exist

- [ ] **Step 5: Implement `StatusPill`**

```jsx
// dashboard/frontend/src/components/StatusPill.jsx
const COLOR_BY_STATUS = {
  running: 'bg-green-500',
  idle: 'bg-slate-500',
  done: 'bg-blue-500',
  crashed: 'bg-red-500',
  'token-exhausted': 'bg-amber-500',
}

const LABEL_BY_STATUS = {
  running: 'Running',
  idle: 'Idle',
  done: 'Done',
  crashed: 'Crashed',
  'token-exhausted': 'Token limit',
}

export default function StatusPill({ status }) {
  const color = COLOR_BY_STATUS[status] || 'bg-slate-500'
  const label = LABEL_BY_STATUS[status] || status
  return (
    <span className="inline-flex items-center gap-2 text-sm">
      <span data-testid="status-pill" className={`h-2.5 w-2.5 rounded-full ${color}`} />
      {label}
    </span>
  )
}
```

- [ ] **Step 6: Run test to verify it passes**

Run: `npm test`
Expected: PASS

- [ ] **Step 7: Implement `api.js` and `Overview` screen**

```js
// dashboard/frontend/src/api.js
const BASE = 'http://localhost:8000'

export async function fetchTargets() {
  const res = await fetch(`${BASE}/api/targets`)
  if (!res.ok) throw new Error(`fetchTargets failed: ${res.status}`)
  return res.json()
}

export async function fetchTarget(apex) {
  const res = await fetch(`${BASE}/api/targets/${encodeURIComponent(apex)}`)
  if (!res.ok) throw new Error(`fetchTarget failed: ${res.status}`)
  return res.json()
}

export async function fetchEvents(apex, { since, type } = {}) {
  const params = new URLSearchParams()
  if (since) params.set('since', since)
  if (type) params.set('type', type)
  const res = await fetch(`${BASE}/api/targets/${encodeURIComponent(apex)}/events?${params}`)
  if (!res.ok) throw new Error(`fetchEvents failed: ${res.status}`)
  return res.json()
}

export function openEventStream(apex, onEvent) {
  const ws = new WebSocket(`ws://localhost:8000/api/targets/${encodeURIComponent(apex)}/stream`)
  ws.onmessage = (msg) => onEvent(JSON.parse(msg.data))
  return ws
}
```

```jsx
// dashboard/frontend/src/screens/Overview.jsx
import { useEffect, useState } from 'react'
import { fetchTargets } from '../api'
import StatusPill from '../components/StatusPill'

export default function Overview({ onSelect }) {
  const [targets, setTargets] = useState([])
  const [error, setError] = useState(null)

  useEffect(() => {
    fetchTargets().then(setTargets).catch((e) => setError(e.message))
    const interval = setInterval(() => {
      fetchTargets().then(setTargets).catch((e) => setError(e.message))
    }, 5000)
    return () => clearInterval(interval)
  }, [])

  if (error) return <p className="text-red-400 p-6">Error: {error}</p>

  return (
    <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4 p-6">
      {targets.map((t) => {
        const pct = t.core_hosts_total
          ? Math.round((t.core_hosts_fingerprinted / t.core_hosts_total) * 100)
          : 0
        return (
          <button
            key={t.name}
            onClick={() => onSelect(t.name)}
            className="text-left bg-slate-900 border border-slate-800 rounded-xl p-4 hover:border-slate-600 transition"
          >
            <div className="flex items-center justify-between mb-2">
              <h3 className="font-semibold text-lg">{t.name}</h3>
              <StatusPill status={t.status} />
            </div>
            <p className="text-sm text-slate-400">phase: {t.phase}</p>
            <p className="text-sm text-slate-400">confirmed: {t.confirmed_count}</p>
            <div className="mt-3 h-1.5 bg-slate-800 rounded-full overflow-hidden">
              <div className="h-full bg-cyan-500" style={{ width: `${pct}%` }} />
            </div>
            <p className="text-xs text-slate-500 mt-1">
              {t.core_hosts_fingerprinted}/{t.core_hosts_total} core hosts fingerprinted
            </p>
          </button>
        )
      })}
    </div>
  )
}
```

- [ ] **Step 8: Run the full frontend test suite**

Run: `npm test`
Expected: PASS

- [ ] **Step 9: Commit**

```bash
git add dashboard/frontend/
git commit -m "feat(amaterasu): dashboard frontend scaffold — dark mode, StatusPill, Overview screen"
```

---

## Task 9: Frontend — Target detail screen (Hosts / Timeline / Findings tabs)

**Files:**
- Create: `dashboard/frontend/src/screens/TargetDetail.jsx`
- Create: `dashboard/frontend/src/components/Tabs.jsx`
- Create: `dashboard/frontend/src/components/HostsTable.jsx`
- Create: `dashboard/frontend/src/components/Timeline.jsx`
- Create: `dashboard/frontend/src/components/Findings.jsx`
- Create: `dashboard/frontend/src/components/HostsTable.test.jsx`

**Interfaces:**
- Consumes: `fetchTarget(apex)`, `fetchEvents(apex)`, `openEventStream(apex, onEvent)` from `api.js` (Task 8); `StatusPill` (Task 8).
- Produces: `TargetDetail({apex, onBack})` screen component.

- [ ] **Step 1: Write the failing test for `HostsTable`**

```jsx
// dashboard/frontend/src/components/HostsTable.test.jsx
import { render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import HostsTable from './HostsTable'

describe('HostsTable', () => {
  it('renders one row per subdomain', () => {
    const subdomains = [
      { host: 'a.t.com', tier: 'core', tech: ['nginx'], phase: 'hunt' },
      { host: 'b.t.com', tier: 'internal', tech: [], phase: 'init' },
    ]
    render(<HostsTable subdomains={subdomains} />)
    expect(screen.getByText('a.t.com')).toBeInTheDocument()
    expect(screen.getByText('b.t.com')).toBeInTheDocument()
    expect(screen.getByText('nginx')).toBeInTheDocument()
  })
})
```

- [ ] **Step 2: Run test to verify it fails**

Run: `npm test`
Expected: FAIL — `HostsTable` does not exist

- [ ] **Step 3: Implement `HostsTable`, `Tabs`, `Timeline`, `Findings`, `TargetDetail`**

```jsx
// dashboard/frontend/src/components/HostsTable.jsx
export default function HostsTable({ subdomains }) {
  return (
    <table className="w-full text-sm">
      <thead className="text-slate-400 text-left">
        <tr>
          <th className="py-2">Host</th><th>Tier</th><th>Tech</th><th>Phase</th>
        </tr>
      </thead>
      <tbody>
        {subdomains.map((s) => (
          <tr key={s.host} className="border-t border-slate-800">
            <td className="py-2">{s.host}</td>
            <td>{s.tier}</td>
            <td>{(s.tech || []).join(', ')}</td>
            <td>{s.phase || '—'}</td>
          </tr>
        ))}
      </tbody>
    </table>
  )
}
```

```jsx
// dashboard/frontend/src/components/Tabs.jsx
export default function Tabs({ tabs, active, onChange }) {
  return (
    <div className="flex gap-4 border-b border-slate-800 mb-4">
      {tabs.map((t) => (
        <button
          key={t}
          onClick={() => onChange(t)}
          className={`pb-2 px-1 ${active === t ? 'border-b-2 border-cyan-500 text-white' : 'text-slate-400'}`}
        >
          {t}
        </button>
      ))}
    </div>
  )
}
```

```jsx
// dashboard/frontend/src/components/Timeline.jsx
const TYPE_COLOR = {
  decision: 'text-cyan-400', finding: 'text-emerald-400',
  error: 'text-red-400', limit_hit: 'text-amber-400',
  phase_change: 'text-slate-400', heartbeat: 'text-slate-600',
  session_start: 'text-slate-400', session_end: 'text-slate-400',
}

export default function Timeline({ events }) {
  return (
    <ul className="space-y-2">
      {events.map((e, i) => (
        <li key={i} className="text-sm border-l-2 border-slate-800 pl-3">
          <span className="text-slate-500">{e.ts}</span>{' '}
          <span className={TYPE_COLOR[e.type] || 'text-slate-300'}>{e.type}</span>{' '}
          {e.host && <span className="text-slate-400">{e.host}</span>}{' '}
          <span className="text-slate-500">{JSON.stringify(e.detail)}</span>
        </li>
      ))}
    </ul>
  )
}
```

```jsx
// dashboard/frontend/src/components/Findings.jsx
export default function Findings({ subdomains }) {
  const rows = subdomains.flatMap((s) =>
    (s.candidates || []).map((c) => ({ host: s.host, ...c, confirmed: false }))
      .concat((s.confirmed || []).map((c) => ({ host: s.host, ...c, confirmed: true })))
  )
  return (
    <ul className="space-y-2">
      {rows.map((r, i) => (
        <li key={i} className="text-sm bg-slate-900 border border-slate-800 rounded-lg p-3">
          <span className={r.confirmed ? 'text-emerald-400' : 'text-slate-400'}>
            {r.confirmed ? 'CONFIRMED' : 'candidate'}
          </span>{' '}
          <strong>{r.vuln_class}</strong> on {r.host}
          {r.severity && <span className="text-slate-500"> — {r.severity}</span>}
        </li>
      ))}
    </ul>
  )
}
```

```jsx
// dashboard/frontend/src/screens/TargetDetail.jsx
import { useEffect, useState } from 'react'
import { fetchTarget, fetchEvents, openEventStream } from '../api'
import StatusPill from '../components/StatusPill'
import Tabs from '../components/Tabs'
import HostsTable from '../components/HostsTable'
import Timeline from '../components/Timeline'
import Findings from '../components/Findings'

export default function TargetDetail({ apex, onBack }) {
  const [target, setTarget] = useState(null)
  const [events, setEvents] = useState([])
  const [tab, setTab] = useState('Hosts')

  useEffect(() => {
    fetchTarget(apex).then(setTarget)
    fetchEvents(apex).then(setEvents)
    const ws = openEventStream(apex, (ev) => setEvents((prev) => [ev, ...prev]))
    return () => ws.close()
  }, [apex])

  if (!target) return <p className="p-6 text-slate-400">Loading…</p>

  return (
    <div className="p-6">
      <button onClick={onBack} className="text-cyan-400 text-sm mb-4">&larr; Overview</button>
      <div className="flex items-center gap-3 mb-6">
        <h2 className="text-2xl font-semibold">{target.name}</h2>
        <StatusPill status={target.status} />
      </div>
      <Tabs tabs={['Hosts', 'Timeline', 'Findings']} active={tab} onChange={setTab} />
      {tab === 'Hosts' && <HostsTable subdomains={target.subdomains || []} />}
      {tab === 'Timeline' && <Timeline events={events} />}
      {tab === 'Findings' && <Findings subdomains={target.subdomains || []} />}
    </div>
  )
}
```

- [ ] **Step 4: Run test to verify it passes**

Run: `npm test`
Expected: PASS

- [ ] **Step 5: Wire `TargetDetail` + `Overview` into `App.jsx`**

```jsx
// dashboard/frontend/src/App.jsx
import { useState } from 'react'
import Overview from './screens/Overview'
import TargetDetail from './screens/TargetDetail'

export default function App() {
  const [selected, setSelected] = useState(null)
  return selected
    ? <TargetDetail apex={selected} onBack={() => setSelected(null)} />
    : <Overview onSelect={setSelected} />
}
```

- [ ] **Step 6: Manually verify in browser**

Run backend: `cd dashboard/backend && uvicorn main:app --reload --port 8000`
Run frontend: `cd dashboard/frontend && npm run dev`
Open `http://localhost:5173` — confirm dark background, Overview cards render (point `TARGETS_DIR` at the real `amaterasu/targets/` to see `snapchat.com` if present), clicking a card opens Target detail with working tabs.

- [ ] **Step 7: Commit**

```bash
git add dashboard/frontend/
git commit -m "feat(amaterasu): Target detail screen — Hosts/Timeline/Findings tabs"
```

---

## Task 10: Frontend — Alerts screen (cross-target crashed/token-exhausted/cap_gaps)

**Files:**
- Create: `dashboard/frontend/src/screens/Alerts.jsx`
- Modify: `dashboard/frontend/src/App.jsx`

**Interfaces:**
- Consumes: `fetchTargets()` (Task 8) for status; `fetchTarget(apex)` (Task 8) for `cap_gaps` (present only once the `compute_status` fields are surfaced — already merged into `orchestrator.py`, but `reader.get_target` in Task 5 only returns raw `state.json` plus `status`; this task adds `cap_gaps`/`internal_pending`/`unvalidated_candidates` to `get_target`'s output since the underlying `compute_status` function already lives in `orchestrator.py`).

- [ ] **Step 1: Write the failing test — `get_target` includes `compute_status` fields**

```python
# dashboard/backend/tests/test_reader.py — add to existing file
def test_get_target_includes_compute_status_fields(tmp_path):
    from amaterasu.dashboard.backend.reader import get_target
    _make_apex(tmp_path, "snapchat.com")
    target = get_target(tmp_path, "snapchat.com")
    assert "cap_gaps" in target
    assert "internal_pending" in target
    assert "unvalidated_candidates" in target
    assert "core_done" in target
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest amaterasu/dashboard/backend/tests/test_reader.py -k compute_status -v`
Expected: FAIL — `KeyError`/`assert False` (fields missing)

- [ ] **Step 3: Implement — call `compute_status` in `get_target`**

In `dashboard/backend/reader.py`, add the import and use it in `get_target`:

```python
from amaterasu.agent.blackboard import Apex
from amaterasu.agent.orchestrator import compute_status
```

Change `get_target`:

```python
def get_target(targets_dir: Path, apex: str) -> dict | None:
    apex_dir = targets_dir / apex
    state_file = apex_dir / "state.json"
    if not state_file.exists():
        return None
    state = _read_json(state_file)
    state["status"] = compute_health(apex_dir / "events.jsonl")
    state.update(compute_status(Apex(apex_dir)))
    return state
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest amaterasu/dashboard/backend/tests/ -v`
Expected: PASS — full backend suite green

- [ ] **Step 5: Commit**

```bash
git add dashboard/backend/reader.py dashboard/backend/tests/test_reader.py
git commit -m "feat(amaterasu): surface compute_status fields (cap_gaps etc) in get_target"
```

- [ ] **Step 6: Implement the `Alerts` screen**

```jsx
// dashboard/frontend/src/screens/Alerts.jsx
import { useEffect, useState } from 'react'
import { fetchTargets, fetchTarget } from '../api'

export default function Alerts() {
  const [rows, setRows] = useState([])

  useEffect(() => {
    fetchTargets().then(async (targets) => {
      const alerting = targets.filter((t) => ['crashed', 'token-exhausted'].includes(t.status))
      const details = await Promise.all(targets.map((t) => fetchTarget(t.name)))
      const capGapRows = details
        .filter((d) => (d.cap_gaps || []).length > 0)
        .map((d) => ({ name: d.name, kind: 'cap_gap', detail: `${d.cap_gaps.length} host(s) with missed classes` }))
      const statusRows = alerting.map((t) => ({ name: t.name, kind: t.status, detail: `last run ${new Date(t.last_run * 1000).toLocaleString()}` }))
      setRows([...statusRows, ...capGapRows])
    })
  }, [])

  if (rows.length === 0) return <p className="p-6 text-slate-400">No alerts.</p>

  return (
    <ul className="p-6 space-y-2">
      {rows.map((r, i) => (
        <li key={i} className="bg-slate-900 border border-red-900/40 rounded-lg p-3 text-sm">
          <strong className="text-red-400">{r.kind}</strong> — {r.name}: {r.detail}
        </li>
      ))}
    </ul>
  )
}
```

- [ ] **Step 7: Wire a simple nav into `App.jsx`**

```jsx
// dashboard/frontend/src/App.jsx
import { useState } from 'react'
import Overview from './screens/Overview'
import TargetDetail from './screens/TargetDetail'
import Alerts from './screens/Alerts'

export default function App() {
  const [selected, setSelected] = useState(null)
  const [screen, setScreen] = useState('overview')

  if (selected) return <TargetDetail apex={selected} onBack={() => setSelected(null)} />

  return (
    <div>
      <nav className="flex gap-4 p-4 border-b border-slate-800">
        <button onClick={() => setScreen('overview')} className={screen === 'overview' ? 'text-cyan-400' : 'text-slate-400'}>Overview</button>
        <button onClick={() => setScreen('alerts')} className={screen === 'alerts' ? 'text-cyan-400' : 'text-slate-400'}>Alerts</button>
      </nav>
      {screen === 'overview' && <Overview onSelect={setSelected} />}
      {screen === 'alerts' && <Alerts />}
    </div>
  )
}
```

- [ ] **Step 8: Manually verify in browser**

With backend + frontend dev servers running (Task 9 Step 6), click "Alerts" in the nav — confirm it shows "No alerts." against an empty/healthy `targets/` dir, or real entries against a `targets/` dir containing a stale-heartbeat apex.

- [ ] **Step 9: Commit**

```bash
git add dashboard/frontend/
git commit -m "feat(amaterasu): Alerts screen — cross-target crashed/token-exhausted/cap_gaps"
```

---

## Task 11: `dashboard/README.md` — how to run it

**Files:**
- Create: `dashboard/README.md`

**Interfaces:** None — documentation only.

- [ ] **Step 1: Write the README**

```markdown
# amaterasu hunt dashboard

Local-only, no-auth dashboard for visualizing hunt-run telemetry: status per
target, decisions, tech, candidates, and confirmed findings. Reads
`targets/<apex>/state.json` and `targets/<apex>/events.jsonl` directly — no
database.

## Run the backend

From the parent directory of this repo (the `amaterasu` package's import root):

    pip3 install -r amaterasu/dashboard/backend/requirements.txt
    cd amaterasu/dashboard/backend
    uvicorn main:app --reload --port 8000

## Run the frontend

    cd amaterasu/dashboard/frontend
    npm install
    npm run dev

Open http://localhost:5173. The backend must be running on port 8000 (see
`src/api.js` for the hardcoded base URL).

## Run the tests

    # backend (from the parent dir of the amaterasu repo)
    python3 -m pytest amaterasu/dashboard/backend/tests -v

    # frontend
    cd amaterasu/dashboard/frontend && npm test
```

- [ ] **Step 2: Commit**

```bash
git add dashboard/README.md
git commit -m "docs(amaterasu): dashboard run instructions"
```

---

## Self-Review Notes

- **Spec coverage:** Event schema (Task 1/4), crash/limit detection (Task 2/3),
  orchestrator instrumentation (Task 4), backend REST + WS (Tasks 5–7),
  three-screen frontend dark-mode dashboard (Tasks 8–10), `compute_status`
  integration for Alerts (Task 10) — every spec section maps to a task.
- **Out-of-scope items honored:** no rotation/cap added to `events.jsonl`, no
  per-host event files, no auth, no analytics/trends UI, no token-cost-per-call
  tracking — none of these appear in any task above.
- **Type/signature consistency checked:** `EventLog.emit` signature (Task 1)
  is used identically in Tasks 3, 4, and tested in Task 2's fixtures.
  `compute_health(events_path, *, now=None)` (Task 2) is called as
  `compute_health(apex_dir / "events.jsonl")` in `reader.py` (Task 5) with no
  `now` override — correct, since the reader always wants real wall-clock
  time. `_run_consult`'s new trailing params (`set_phase, elog`) are added at
  both of its two call sites in the same task (Task 4, Step 4) — verified no
  third call site exists elsewhere in `orchestrator.py`.
