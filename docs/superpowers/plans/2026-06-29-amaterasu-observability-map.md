# amaterasu Observability Map Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Give the hunt agent an Obsidian-style node-web that shows what it thought, what it did, why, which tools ran with what result, and how each step caused the next — plus let a human steer the next move from the map. Fix the per-host status bug along the way.

**Architecture:** `events.jsonl` stays the single source of truth; every event gains a stable `id` + optional `parent`, plus new `reasoning` / `tool_run` / `consult` / `directive_consumed` types. A pure `agent/graph.py` derives `{nodes, edges}` from the log; the FastAPI backend serves it; a React Flow "Map" tab renders rich node cards with a dagre⇄force toggle. Steering is an async file queue (`directives.jsonl`) the orchestrator drains at phase boundaries.

**Tech Stack:** Python 3 (stdlib + FastAPI/pytest), React + Vite + Tailwind + Vitest, `reactflow` + `dagre`.

## Global Constraints

- **Package rooting:** every module imports as `amaterasu.<sub>`. Run pytest from INSIDE the repo (`cd amaterasu && python3 -m pytest …`); `conftest.py` roots imports. Runtime `python3 -m amaterasu.…` runs from the PARENT dir.
- **Determinism / no DB:** scope, status, graph derivation are deterministic code, never LLM judgment. Files are the source of truth; no database, no second graph artifact.
- **Single source of truth:** the graph is a pure function of `events.jsonl`. Never write a parallel graph file.
- **Injectable deps:** keep provider / runner_fn / event_log injectable so `--mock` and tests stay honest.
- **Telemetry never blocks the hunt:** capture failures log-and-continue; the `rationale` field is optional with a truncated-raw fallback.
- **Fail-closed scope:** any new write path into the agent (directives) is scope-gated; an out-of-scope `seed_host` is rejected.
- **Backward compatibility:** new event fields are additive (`id`, `parent`); existing readers/tests must keep passing.
- **Dashboard stays local-only, no-auth** (single local operator).

---

## SLICE 1 — Per-host status fix + event id/parent

### Task 1: Event `id` + `parent` (resumable, monotonic)

**Files:**
- Modify: `agent/telemetry.py` (`EventLog.__init__`, `EventLog.emit`)
- Test: `agent/tests/test_telemetry.py`

**Interfaces:**
- Produces: `EventLog.emit(type, *, host=None, phase=None, detail=None, parent=None) -> str` — now returns the assigned event id (`"e0"`, `"e1"`, …). Each appended record gains `"id"` and `"parent"` keys.

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_telemetry.py  (add to existing file)
import json
from amaterasu.agent.telemetry import EventLog

def test_emit_assigns_monotonic_ids_and_returns_them(tmp_path):
    log = EventLog(tmp_path)
    id0 = log.emit("session_start")
    id1 = log.emit("phase_change", phase="recon", parent=id0)
    assert (id0, id1) == ("e0", "e1")
    recs = [json.loads(l) for l in (tmp_path / "events.jsonl").read_text().splitlines()]
    assert recs[0]["id"] == "e0" and recs[0]["parent"] is None
    assert recs[1]["id"] == "e1" and recs[1]["parent"] == "e0"

def test_emit_id_resumes_from_existing_file(tmp_path):
    EventLog(tmp_path).emit("session_start")          # writes e0
    resumed = EventLog(tmp_path)                       # new log over same file
    assert resumed.emit("heartbeat") == "e1"           # continues, not e0
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_telemetry.py -k "monotonic_ids or id_resumes" -v`
Expected: FAIL — `emit` returns `None`, no `id` key.

- [ ] **Step 3: Implement**

In `EventLog.__init__`, after `self.path` is set, seed the sequence from existing lines:

```python
        self._seq = 0
        if self.path.exists():
            self._seq = sum(
                1 for l in self.path.read_text(encoding="utf-8").splitlines() if l.strip()
            )
```

Change `emit` to assign/return an id and record `parent`:

```python
    def emit(self, type: str, *, host: str | None = None,
              phase: str | None = None, detail: dict | None = None,
              parent: str | None = None) -> str:
        with self._lock:
            eid = f"e{self._seq}"
            self._seq += 1
            rec = {"id": eid, "parent": parent, "ts": _now(), "host": host,
                   "phase": phase, "type": type, "detail": detail or {}}
            line = json.dumps(rec) + "\n"
            try:
                with self.path.open("a", encoding="utf-8") as f:
                    f.write(line)
            except OSError as exc:
                print(f"telemetry: failed to write event ({exc}) — continuing")
            return eid
```

(The id assignment moves inside the lock so concurrent heartbeat + main-thread emits can't collide on `_seq`.)

- [ ] **Step 4: Run tests**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_telemetry.py -v`
Expected: PASS (new + existing).

- [ ] **Step 5: Commit**

```bash
git add agent/telemetry.py agent/tests/test_telemetry.py
git commit -m "feat(telemetry): stable monotonic event ids + parent links"
```

---

### Task 2: Per-host phase & status derived from events

**Files:**
- Modify: `agent/telemetry.py` (refactor `compute_health`, add helpers)
- Modify: `dashboard/backend/reader.py` (`get_target`)
- Test: `agent/tests/test_telemetry.py`, `dashboard/backend/tests/test_reader.py`

**Interfaces:**
- Consumes: `EventLog` records with `id/parent/ts/host/phase/type/detail` (Task 1).
- Produces:
  - `telemetry.parse_events(events_path: Path) -> list[dict]` — tolerant JSONL parse (oldest→newest).
  - `telemetry.compute_health_from(records: list[dict], *, now=None) -> str` — the existing status logic over already-parsed records.
  - `telemetry.host_health(records, host, *, now=None) -> str` — status for one host (filter `host == h`, else `"idle"`).
  - `telemetry.host_phase(records, host) -> str` — latest `phase` seen on a record for that host, default `"init"`.
  - `compute_health(events_path, *, now=None) -> str` keeps its current signature (now wraps the two helpers).

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_telemetry.py
from datetime import datetime, timezone
from amaterasu.agent.telemetry import (parse_events, host_health, host_phase)

def _write(tmp_path, recs):
    import json
    (tmp_path / "events.jsonl").write_text(
        "\n".join(json.dumps(r) for r in recs) + "\n", encoding="utf-8")
    return parse_events(tmp_path / "events.jsonl")

def test_host_phase_is_latest_host_tagged_phase(tmp_path):
    recs = _write(tmp_path, [
        {"id": "e0", "ts": "2026-06-29T00:00:00Z", "host": "a.x", "phase": "fingerprint", "type": "phase_change", "detail": {}},
        {"id": "e1", "ts": "2026-06-29T00:00:01Z", "host": "a.x", "phase": "hunt", "type": "decision", "detail": {}},
        {"id": "e2", "ts": "2026-06-29T00:00:02Z", "host": "b.x", "phase": "triage", "type": "phase_change", "detail": {}},
    ])
    assert host_phase(recs, "a.x") == "hunt"
    assert host_phase(recs, "b.x") == "triage"
    assert host_phase(recs, "never.x") == "init"

def test_host_health_filters_to_that_host(tmp_path):
    now = datetime(2026, 6, 29, 0, 1, 0, tzinfo=timezone.utc)
    recs = _write(tmp_path, [
        {"id": "e0", "ts": "2026-06-29T00:00:59Z", "host": "fresh.x", "phase": "hunt", "type": "heartbeat", "detail": {}},
        {"id": "e1", "ts": "2026-06-29T00:00:00Z", "host": "stale.x", "phase": "hunt", "type": "heartbeat", "detail": {}},
    ])
    assert host_health(recs, "fresh.x", now=now) == "running"   # 1s old
    assert host_health(recs, "stale.x", now=now) == "crashed"   # 60s old > 30s
    assert host_health(recs, "missing.x", now=now) == "idle"
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_telemetry.py -k "host_phase or host_health" -v`
Expected: FAIL — names not defined.

- [ ] **Step 3: Implement**

In `agent/telemetry.py` add the helpers and refactor `compute_health` to reuse them:

```python
def parse_events(events_path: Path) -> list[dict]:
    if not events_path.exists():
        return []
    out = []
    for l in events_path.read_text(encoding="utf-8").splitlines():
        if not l.strip():
            continue
        try:
            out.append(json.loads(l))
        except json.JSONDecodeError:
            continue
    return out


def compute_health_from(records: list[dict], *, now: datetime | None = None) -> str:
    now = now or datetime.now(timezone.utc)
    if not records:
        return "idle"
    last = records[-1]
    last_type = last.get("type")
    if last_type == "session_end":
        return "done" if (last.get("detail") or {}).get("reason") == "done" else "idle"
    if last_type == "limit_hit":
        return "token-exhausted"
    try:
        age = (now - _parse_ts(last["ts"])).total_seconds()
    except (KeyError, ValueError):
        return "crashed"
    return "crashed" if age > HEARTBEAT_INTERVAL * CRASH_MULTIPLIER else "running"


def host_health(records: list[dict], host: str, *, now: datetime | None = None) -> str:
    return compute_health_from([r for r in records if r.get("host") == host], now=now)


def host_phase(records: list[dict], host: str) -> str:
    phase = "init"
    for r in records:
        if r.get("host") == host and r.get("phase"):
            phase = r["phase"]
    return phase
```

Replace the body of the existing `compute_health(events_path, *, now=None)` so it preserves the crash-on-truncated-last-line behavior but delegates the status decision:

```python
def compute_health(events_path: Path, *, now: datetime | None = None) -> str:
    if not events_path.exists():
        return "idle"
    lines = [l for l in events_path.read_text(encoding="utf-8").splitlines() if l.strip()]
    if not lines:
        return "idle"
    records = []
    for i, l in enumerate(lines):
        try:
            records.append(json.loads(l))
        except json.JSONDecodeError:
            if i == len(lines) - 1:
                return "crashed"
            raise
    return compute_health_from(records, now=now)
```

- [ ] **Step 4: Write the reader test (the actual bug fix)**

```python
# dashboard/backend/tests/test_reader.py  (add)
import json
from amaterasu.dashboard.backend import reader

def test_get_target_host_phase_comes_from_events_not_init(tmp_path):
    apex = tmp_path / "acme.com"
    (apex).mkdir()
    (apex / "state.json").write_text(json.dumps({
        "name": "acme.com", "phase": "hunt",
        "subdomains": [{"host": "api.acme.com", "tier": "core", "tech": []}],
        "intel": [], "confirmed": [],
    }))
    # host has a state.json WITHOUT a phase key (reproduces the real bug)
    hdir = apex / "api.acme.com"; hdir.mkdir()
    (hdir / "state.json").write_text(json.dumps({"host": "api.acme.com", "candidates": [], "confirmed": []}))
    (apex / "events.jsonl").write_text("\n".join([
        json.dumps({"id": "e0", "ts": "2026-06-29T00:00:00Z", "host": "api.acme.com", "phase": "fingerprint", "type": "phase_change", "detail": {}}),
        json.dumps({"id": "e1", "ts": "2026-06-29T00:00:01Z", "host": "api.acme.com", "phase": "hunt", "type": "decision", "detail": {}}),
    ]) + "\n")
    target = reader.get_target(tmp_path, "acme.com")
    entry = target["subdomains"][0]
    assert entry["phase"] == "hunt"          # was always "init" before the fix
    assert entry["status"] in {"running", "crashed", "idle"}  # derived, not absent
```

- [ ] **Step 5: Implement the reader change**

In `dashboard/backend/reader.py`, import the helpers and replace the per-subdomain phase line in `get_target`:

```python
from amaterasu.agent.telemetry import compute_health, parse_events, host_health, host_phase
```

```python
    records = parse_events(apex_dir / "events.jsonl")
    for entry in state.get("subdomains", []):
        host_st = _host_state(apex_dir, entry["host"])
        entry["phase"] = host_phase(records, entry["host"])
        entry["status"] = host_health(records, entry["host"])
        entry["candidates"] = host_st.get("candidates", [])
        entry["confirmed"] = host_st.get("confirmed", [])
```

(Leave `state["status"] = compute_health(...)` for the apex unchanged.)

- [ ] **Step 6: Run tests**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_telemetry.py dashboard/backend/tests/test_reader.py -v`
Expected: PASS (new + existing).

- [ ] **Step 7: Commit**

```bash
git add agent/telemetry.py dashboard/backend/reader.py agent/tests/test_telemetry.py dashboard/backend/tests/test_reader.py
git commit -m "fix(dashboard): derive per-host phase+status from events (kills the all-init bug)"
```

---

## SLICE 2 — Capture: tool_run, reasoning, consult

### Task 3: `tool_run` instrumentation around `runner_fn`

**Files:**
- Modify: `agent/orchestrator.py` (add `_host_of`, `_instrument_runner`; wrap `runner_fn` inside `run()`)
- Test: `agent/tests/test_orchestrator.py` (or the existing orchestrator test module)

**Interfaces:**
- Consumes: injected `runner_fn(tool, target) -> ToolResult` (fields: `tool, target, command, exit_code, stdout, stderr, duration_s, output_files, scope_ok, ran`); `EventLog.emit` (Task 1).
- Produces: `_instrument_runner(runner_fn, elog, evidence_dir) -> runner_fn'` — same signature, emits a `tool_run` event per call and writes full stdout to `evidence_dir`.

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_orchestrator.py
import json
from types import SimpleNamespace
from pathlib import Path
from amaterasu.agent.telemetry import EventLog
from amaterasu.agent.orchestrator import _instrument_runner, _host_of

def test_host_of_extracts_hostname():
    assert _host_of("https://api.x.com/login?a=1") == "api.x.com"
    assert _host_of("api.x.com") == "api.x.com"
    assert _host_of(None) is None

def test_instrument_runner_emits_tool_run_and_writes_evidence(tmp_path):
    elog = EventLog(tmp_path)
    ev = tmp_path / "evidence"
    def fake_runner(tool, target):
        return SimpleNamespace(tool=tool, target=target, command="httpx ...",
                               exit_code=0, stdout="LOTS OF OUTPUT", stderr="",
                               duration_s=1.5, output_files=[], scope_ok=True, ran=True)
    runner = _instrument_runner(fake_runner, elog, ev)
    res = runner("httpx", "https://api.x.com")
    assert res.exit_code == 0                      # passthrough unchanged
    rec = [json.loads(l) for l in (tmp_path / "events.jsonl").read_text().splitlines()][-1]
    assert rec["type"] == "tool_run"
    assert rec["host"] == "api.x.com"
    assert rec["detail"]["tool"] == "httpx"
    assert rec["detail"]["exit"] == 0
    assert rec["detail"]["duration_ms"] == 1500
    ref = rec["detail"]["result_ref"]
    assert (tmp_path / ref).read_text() == "LOTS OF OUTPUT"   # full output on disk, not in the log
    assert "LOTS OF OUTPUT" not in json.dumps(rec["detail"])  # only summary inline
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_orchestrator.py -k "instrument_runner or host_of" -v`
Expected: FAIL — names not defined.

- [ ] **Step 3: Implement**

Add near the other module-level helpers in `agent/orchestrator.py`:

```python
from urllib.parse import urlparse

def _host_of(target: str | None) -> str | None:
    if not target:
        return None
    netloc = urlparse(target).netloc if "//" in target else target
    return netloc.split("@")[-1].split(":")[0] or None


def _instrument_runner(runner_fn, elog, evidence_dir: Path):
    """Wrap a (tool, target)->ToolResult callable so every call lands on the
    timeline as a tool_run event. Full stdout goes to evidence/<id>.txt; the
    event keeps only a summary + a relative result_ref."""
    evidence_dir = Path(evidence_dir)

    def wrapped(tool, target):
        res = runner_fn(tool, target)
        stdout = getattr(res, "stdout", "") or ""
        evidence_dir.mkdir(parents=True, exist_ok=True)
        ref = None
        detail = {
            "tool": getattr(res, "tool", tool),
            "target": getattr(res, "target", target),
            "exit": getattr(res, "exit_code", None),
            "ran": getattr(res, "ran", False),
            "duration_ms": int(round(getattr(res, "duration_s", 0.0) * 1000)),
            "summary": stdout[:200],
        }
        eid = elog.emit("tool_run", host=_host_of(detail["target"]),
                        phase=elog._current_phase, detail=detail)
        if stdout:
            fname = evidence_dir / f"{eid}.txt"
            fname.write_text(stdout, encoding="utf-8")
            ref = str(fname.relative_to(evidence_dir.parent))
        detail["result_ref"] = ref
        return res
    return wrapped
```

- [ ] **Step 4: Wire it into `run()`**

In `agent/orchestrator.py`, immediately after `elog` is created (just below `elog = event_log or EventLog(apex.dir)`), wrap the injected runner:

```python
    runner_fn = _instrument_runner(runner_fn, elog, apex.dir / "evidence")
```

- [ ] **Step 5: Run tests**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_orchestrator.py -v`
Expected: PASS. Then full mock smoke: `cd amaterasu && python3 -m pytest agent/tests -q`.

- [ ] **Step 6: Commit**

```bash
git add agent/orchestrator.py agent/tests/test_orchestrator.py
git commit -m "feat(telemetry): tool_run events for every deterministic tool call (evidence on disk)"
```

---

### Task 4: `reasoning` events at hunt + validate

**Files:**
- Modify: `agent/orchestrator.py` (hunt loop ~line 362, validate decision ~line 375)
- Test: `agent/tests/test_orchestrator.py`

**Interfaces:**
- Consumes: candidate dicts from the hunt agent (`vuln_class`, `proof_note`, optional `rationale`, optional `confidence`); `hres["raw"]`; `EventLog.emit`.
- Produces: a `reasoning` event per candidate (`detail={summary, confidence, next_action}`) whose `id` becomes the `parent` of that candidate's `finding` event, giving the map a causal chain `host → reasoning → finding`.

- [ ] **Step 1: Write the failing test**

Use the project's existing mock-run harness (FakeProvider scripted to return one hunt candidate). Add:

```python
# agent/tests/test_orchestrator.py
import json
from amaterasu.agent.telemetry import parse_events

def test_hunt_emits_reasoning_parenting_the_finding(run_mock_hunt):
    """run_mock_hunt is the existing helper that runs orchestrator.run() with a
    FakeProvider returning a single candidate {'vuln_class':'xss','proof_note':'reflected in q'}.
    Returns the apex dir."""
    apex_dir = run_mock_hunt(candidate={"vuln_class": "xss", "proof_note": "reflected in q"})
    recs = parse_events(apex_dir / "events.jsonl")
    reasoning = [r for r in recs if r["type"] == "reasoning"]
    finding = [r for r in recs if r["type"] == "finding" and r["detail"].get("vuln_class") == "xss"][0]
    assert reasoning, "expected a reasoning event for the candidate"
    assert reasoning[0]["detail"]["summary"] == "reflected in q"   # falls back to proof_note
    assert reasoning[0]["detail"]["next_action"] == "xss"
    assert finding["parent"] == reasoning[0]["id"]                 # causal link
```

> If `run_mock_hunt` does not yet exist, add it to `agent/tests/conftest.py` as a thin wrapper over the existing mock-run fixture used by the current orchestrator tests (same provider/runner/query injectables, `phases=["hunt","validate"]`, one seeded surface item). Reuse whatever the nearest existing orchestrator test already constructs — do not invent a new provider.

- [ ] **Step 2: Run test to verify it fails**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_orchestrator.py -k reasoning_parenting -v`
Expected: FAIL — no `reasoning` event emitted.

- [ ] **Step 3: Implement**

In the hunt loop of `run()`, replace the candidate block (currently `sd.add_candidate(cand)` then the `finding` emit at ~line 366) with reasoning-then-finding:

```python
                sd.add_candidate(cand)
                rid = elog.emit(
                    "reasoning", host=sub["host"], phase="hunt",
                    detail={
                        "summary": cand.get("rationale") or cand.get("proof_note")
                                   or (hres.get("raw") or "")[:200],
                        "confidence": cand.get("confidence"),
                        "next_action": cand.get("vuln_class"),
                    })
                elog.emit("finding", host=sub["host"], phase="hunt", parent=rid,
                          detail={"vuln_class": cand.get("vuln_class"), "confirmed": False})
```

Thread `rid` into the validate decision so the chain continues — change the validate `decision` emit (~line 375) to `parent=rid`:

```python
                vdecision = elog.emit("decision", host=sub["host"], phase="validate", parent=rid,
                          detail={"action": "validate", "confirmed": vdata.get("confirmed", False)})
```

And the confirmed `finding` emit (~line 383) to `parent=vdecision`:

```python
                    elog.emit("finding", host=sub["host"], phase="validate", parent=vdecision,
                              detail={"vuln_class": cand.get("vuln_class"), "confirmed": True,
                                      "severity": vdata.get("severity", "unknown")})
```

- [ ] **Step 4: Add the `rationale` hint to the hunt persona (optional field, fallback-safe)**

In the hunt agent persona prompt (`agents/` hunt role used by `run_agent("hunt", …)`), add one line to the output-schema description: `Include a short "rationale" string per candidate explaining WHY you believe it (one sentence).` The fallback in Step 3 guarantees the pipeline works even when the model omits it.

- [ ] **Step 5: Run tests**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_orchestrator.py -v`
Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add agent/orchestrator.py agents/ agent/tests/
git commit -m "feat(telemetry): reasoning events with causal parent links (host->reasoning->finding)"
```

---

### Task 5: `consult` events from the senior layer

**Files:**
- Modify: `agent/orchestrator.py` (`_run_consult`, ~line 90-95 where the senior `decision` is emitted)
- Test: `agent/tests/test_consult.py` (existing module)

**Interfaces:**
- Consumes: the consult result inside `_run_consult`; `EventLog.emit`.
- Produces: a `consult` event `detail={reason, advice_summary, leads}` per senior consultation.

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_consult.py  (add)
import json
from amaterasu.agent.telemetry import parse_events

def test_consult_emits_consult_event(run_mock_consult):
    """run_mock_consult drives a hunt where the hunter returns a consult request
    {'reason':'blocked', 'question':'how do I bypass?'} and the senior returns one lead."""
    apex_dir = run_mock_consult()
    recs = parse_events(apex_dir / "events.jsonl")
    consult = [r for r in recs if r["type"] == "consult"]
    assert consult, "expected a consult event"
    assert consult[0]["detail"]["reason"] == "blocked"
    assert "advice_summary" in consult[0]["detail"]
```

> If `run_mock_consult` is absent, build it in `conftest.py` from the existing consult-test scaffolding in `test_consult.py` (the module already constructs consult flows — reuse its FakeProvider script).

- [ ] **Step 2: Run test to verify it fails**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_consult.py -k emits_consult_event -v`
Expected: FAIL.

- [ ] **Step 3: Implement**

In `_run_consult`, where the senior result is available (alongside the existing `elog.emit("decision", host=…, phase="senior", …)` at ~line 95), add a `consult` event. Use the consult-request `signal`/`reason` and a truncated advice summary:

```python
    elog.emit("consult", host=sub["host"], phase="senior",
              detail={
                  "reason": signal.get("reason"),
                  "advice_summary": (cres.get("raw") or "")[:200] if isinstance(cres, dict) else "",
                  "leads": [c.get("vuln_class") for c in (redata or []) if isinstance(c, dict)],
              })
```

> Adjust local variable names (`signal`, `cres`, `redata`) to whatever `_run_consult` actually binds — read the function top before editing. The event shape (`reason`, `advice_summary`, `leads`) is the contract; the sources are local.

- [ ] **Step 4: Run tests**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_consult.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add agent/orchestrator.py agent/tests/test_consult.py
git commit -m "feat(telemetry): consult events from the senior layer"
```

---

## SLICE 3 — Graph derivation + API

### Task 6: `agent/graph.py` — pure event→graph builder

**Files:**
- Create: `agent/graph.py`
- Test: `agent/tests/test_graph.py`

**Interfaces:**
- Consumes: `list[dict]` events (each `{id, parent, ts, host, phase, type, detail}`).
- Produces: `build_graph(events) -> {"nodes": list[dict], "edges": list[dict]}`.
  - node: `{"id": str, "type": str, "host": str|None, "label": str, "data": dict}`
  - edge: `{"id": str, "source": str, "target": str, "kind": "causal"|"containment"|"reference"}`
  - Structural node ids: `target:<apex>` (label = apex), `host:<h>`.
  - Event nodes use the event `id`; `type` mirrors the event type (`reasoning`/`tool_run`/`consult`/`finding`/`decision`/`phase_change`/…).

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_graph.py
from amaterasu.agent.graph import build_graph

EVENTS = [
    {"id": "e0", "parent": None, "ts": "t0", "host": None, "phase": "recon", "type": "phase_change", "detail": {}},
    {"id": "e1", "parent": None, "ts": "t1", "host": "api.x", "phase": "hunt", "type": "reasoning",
     "detail": {"summary": "reflected param", "next_action": "xss"}},
    {"id": "e2", "parent": "e1", "ts": "t2", "host": "api.x", "phase": "hunt", "type": "finding",
     "detail": {"vuln_class": "xss", "confirmed": False}},
    {"id": "e3", "parent": None, "ts": "t3", "host": "api.x", "phase": "fingerprint", "type": "tool_run",
     "detail": {"tool": "httpx", "exit": 0}},
]

def test_build_graph_nodes_and_edges():
    g = build_graph(EVENTS, apex="x")
    ids = {n["id"] for n in g["nodes"]}
    assert "target:x" in ids and "host:api.x" in ids
    assert {"e1", "e2", "e3"} <= ids            # event nodes present
    edges = {(e["source"], e["target"], e["kind"]) for e in g["edges"]}
    assert ("e1", "e2", "causal") in edges       # parent link
    assert ("host:api.x", "e1", "containment") in edges
    assert ("target:x", "host:api.x", "containment") in edges

def test_build_graph_is_deterministic():
    assert build_graph(EVENTS, apex="x") == build_graph(EVENTS, apex="x")

def test_build_graph_tolerates_dangling_parent():
    g = build_graph([{"id": "e9", "parent": "nope", "ts": "t", "host": "a.x",
                      "phase": "hunt", "type": "finding", "detail": {}}], apex="x")
    # dangling parent must not create a causal edge to a non-existent node
    assert all(e["kind"] != "causal" for e in g["edges"])
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_graph.py -v`
Expected: FAIL — module missing.

- [ ] **Step 3: Implement**

```python
# agent/graph.py
"""Pure, deterministic event-log -> node/edge graph. No I/O. The graph is a
function of events.jsonl alone (single source of truth — never a stored artifact)."""
from __future__ import annotations


def _label(ev: dict) -> str:
    d = ev.get("detail") or {}
    t = ev.get("type")
    if t == "reasoning":
        return d.get("summary", "reasoning")[:80] or "reasoning"
    if t == "tool_run":
        return f"{d.get('tool', 'tool')} [{d.get('exit')}]"
    if t == "finding":
        vc = d.get("vuln_class", "finding")
        return f"{vc} ✓" if d.get("confirmed") else f"{vc} ?"
    if t == "consult":
        return f"consult: {d.get('reason', '')}"
    if t == "phase_change":
        return f"phase → {ev.get('phase')}"
    return t or "event"


def build_graph(events: list[dict], *, apex: str) -> dict:
    nodes: list[dict] = []
    edges: list[dict] = []
    seen_ids: set[str] = set()
    hosts: set[str] = set()

    target_id = f"target:{apex}"
    nodes.append({"id": target_id, "type": "target", "host": None,
                  "label": apex, "data": {}})
    seen_ids.add(target_id)

    def ensure_host(h: str) -> str:
        hid = f"host:{h}"
        if h not in hosts:
            hosts.add(h)
            nodes.append({"id": hid, "type": "host", "host": h, "label": h, "data": {}})
            seen_ids.add(hid)
            edges.append({"id": f"{target_id}->{hid}", "source": target_id,
                          "target": hid, "kind": "containment"})
        return hid

    # First pass: event nodes (so causal edges can validate their endpoints).
    for ev in events:
        eid = ev.get("id")
        if not eid:
            continue
        nodes.append({"id": eid, "type": ev.get("type", "event"),
                      "host": ev.get("host"), "label": _label(ev),
                      "data": ev.get("detail") or {}})
        seen_ids.add(eid)

    # Second pass: edges.
    for ev in events:
        eid = ev.get("id")
        if not eid:
            continue
        h = ev.get("host")
        if h:
            hid = ensure_host(h)
            edges.append({"id": f"{hid}->{eid}", "source": hid, "target": eid,
                          "kind": "containment"})
        parent = ev.get("parent")
        if parent and parent in seen_ids:
            edges.append({"id": f"{parent}->{eid}", "source": parent, "target": eid,
                          "kind": "causal"})

    return {"nodes": nodes, "edges": edges}
```

- [ ] **Step 4: Run tests**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_graph.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add agent/graph.py agent/tests/test_graph.py
git commit -m "feat(graph): pure deterministic event-log -> node/edge graph"
```

---

### Task 7: `/graph` endpoint + reader wrapper + frontend fetch

**Files:**
- Modify: `dashboard/backend/reader.py` (add `get_graph`)
- Modify: `dashboard/backend/main.py` (add route)
- Modify: `dashboard/frontend/src/api.js` (add `fetchGraph`)
- Test: `dashboard/backend/tests/test_reader.py`, `dashboard/backend/tests/test_api.py`

**Interfaces:**
- Consumes: `parse_events` (Task 2), `graph.build_graph` (Task 6).
- Produces: `reader.get_graph(targets_dir, apex) -> {"nodes", "edges"} | None`; `GET /api/targets/{apex}/graph`; `fetchGraph(apex) -> Promise<{nodes, edges}>`.

- [ ] **Step 1: Write the failing tests**

```python
# dashboard/backend/tests/test_reader.py
import json
from amaterasu.dashboard.backend import reader

def test_get_graph_builds_from_events(tmp_path):
    apex = tmp_path / "x"; apex.mkdir()
    (apex / "state.json").write_text(json.dumps({"name": "x", "subdomains": []}))
    (apex / "events.jsonl").write_text(json.dumps(
        {"id": "e0", "parent": None, "ts": "t", "host": "api.x", "phase": "hunt",
         "type": "finding", "detail": {"vuln_class": "xss"}}) + "\n")
    g = reader.get_graph(tmp_path, "x")
    assert {n["id"] for n in g["nodes"]} >= {"target:x", "host:api.x", "e0"}

def test_get_graph_missing_apex_returns_none(tmp_path):
    assert reader.get_graph(tmp_path, "nope") is None
```

```python
# dashboard/backend/tests/test_api.py  (add, mirroring the existing client setup)
def test_graph_route(client_and_dir):
    client, tmp = client_and_dir
    # reuse however this module seeds a target; assert the route shape:
    apex = "x"
    (tmp / apex).mkdir(exist_ok=True)
    (tmp / apex / "state.json").write_text('{"name":"x","subdomains":[]}')
    (tmp / apex / "events.jsonl").write_text(
        '{"id":"e0","parent":null,"ts":"t","host":"a.x","phase":"hunt","type":"finding","detail":{}}\n')
    r = client.get(f"/api/targets/{apex}/graph")
    assert r.status_code == 200
    body = r.json()
    assert "nodes" in body and "edges" in body
```

> Match `client_and_dir` to the existing fixture name in `test_api.py`; if the module builds the client inline, follow that exact pattern instead.

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd amaterasu && python3 -m pytest dashboard/backend/tests -k graph -v`
Expected: FAIL — `get_graph` / route missing.

- [ ] **Step 3: Implement reader + route**

`reader.py`:

```python
from amaterasu.agent import graph as graph_mod

def get_graph(targets_dir: Path, apex: str) -> dict | None:
    apex_dir = targets_dir / apex
    if not (apex_dir / "state.json").exists():
        return None
    records = parse_events(apex_dir / "events.jsonl")
    return graph_mod.build_graph(records, apex=apex)
```

`main.py` (add a route next to the events route):

```python
    @app.get("/api/targets/{apex}/graph")
    def get_graph(apex: str):
        g = reader.get_graph(targets_dir, apex)
        if g is None:
            raise HTTPException(status_code=404, detail="apex not found")
        return g
```

`api.js`:

```javascript
export async function fetchGraph(apex) {
  const res = await fetch(`${BASE}/api/targets/${encodeURIComponent(apex)}/graph`)
  if (!res.ok) throw new Error(`fetchGraph failed: ${res.status}`)
  return res.json()
}
```

- [ ] **Step 4: Run tests**

Run: `cd amaterasu && python3 -m pytest dashboard/backend/tests -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add dashboard/backend/reader.py dashboard/backend/main.py dashboard/frontend/src/api.js dashboard/backend/tests/
git commit -m "feat(dashboard): /graph endpoint + reader.get_graph + fetchGraph"
```

---

## SLICE 4 — React Flow node-web UI

### Task 8: Graph-patch reducer + deps (pure JS, TDD-able)

**Files:**
- Modify: `dashboard/frontend/package.json` (add `reactflow`, `dagre`)
- Create: `dashboard/frontend/src/graph/patch.js`
- Test: `dashboard/frontend/src/graph/patch.test.js`

**Interfaces:**
- Produces:
  - `applyEvent(graph, event) -> graph` — given the current `{nodes, edges}` and one new event, return the next graph (adds the event node, its host/containment edge, and a causal edge if `parent` exists). Idempotent on duplicate `id`.
  - `eventToNode(event) -> node`, `eventToEdges(event) -> edge[]` (helpers; mirror `agent/graph.py` shapes so live-patched nodes match server-built ones).

- [ ] **Step 1: Add deps**

Run: `cd amaterasu/dashboard/frontend && npm install reactflow dagre`
Expected: `package.json` gains both.

- [ ] **Step 2: Write the failing test**

```javascript
// dashboard/frontend/src/graph/patch.test.js
import { describe, it, expect } from 'vitest'
import { applyEvent } from './patch'

const base = { nodes: [{ id: 'host:a.x', type: 'host' }], edges: [] }

describe('applyEvent', () => {
  it('adds an event node + containment + causal edge', () => {
    let g = applyEvent(base, { id: 'e1', parent: null, host: 'a.x', type: 'reasoning', detail: { summary: 'why' } })
    g = applyEvent(g, { id: 'e2', parent: 'e1', host: 'a.x', type: 'finding', detail: { vuln_class: 'xss' } })
    expect(g.nodes.map((n) => n.id)).toContain('e2')
    expect(g.edges).toEqual(expect.arrayContaining([
      expect.objectContaining({ source: 'host:a.x', target: 'e1', kind: 'containment' }),
      expect.objectContaining({ source: 'e1', target: 'e2', kind: 'causal' }),
    ]))
  })

  it('is idempotent on duplicate id', () => {
    const ev = { id: 'e1', parent: null, host: 'a.x', type: 'reasoning', detail: {} }
    const once = applyEvent(base, ev)
    const twice = applyEvent(once, ev)
    expect(twice.nodes.filter((n) => n.id === 'e1')).toHaveLength(1)
  })
})
```

- [ ] **Step 3: Run test to verify it fails**

Run: `cd amaterasu/dashboard/frontend && npm test -- patch`
Expected: FAIL — module missing.

- [ ] **Step 4: Implement**

```javascript
// dashboard/frontend/src/graph/patch.js
export function eventToNode(ev) {
  return { id: ev.id, type: ev.type, host: ev.host ?? null, data: ev.detail || {} }
}

export function eventToEdges(ev, existingIds) {
  const edges = []
  if (ev.host) {
    const hid = `host:${ev.host}`
    edges.push({ id: `${hid}->${ev.id}`, source: hid, target: ev.id, kind: 'containment' })
  }
  if (ev.parent && existingIds.has(ev.parent)) {
    edges.push({ id: `${ev.parent}->${ev.id}`, source: ev.parent, target: ev.id, kind: 'causal' })
  }
  return edges
}

export function applyEvent(graph, ev) {
  if (!ev || !ev.id) return graph
  const ids = new Set(graph.nodes.map((n) => n.id))
  if (ids.has(ev.id)) return graph                 // idempotent
  const node = eventToNode(ev)
  const edgeIds = new Set(graph.edges.map((e) => e.id))
  const newEdges = eventToEdges(ev, new Set([...ids, ev.id])).filter((e) => !edgeIds.has(e.id))
  return { nodes: [...graph.nodes, node], edges: [...graph.edges, ...newEdges] }
}
```

- [ ] **Step 5: Run test**

Run: `cd amaterasu/dashboard/frontend && npm test -- patch`
Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add dashboard/frontend/package.json dashboard/frontend/package-lock.json dashboard/frontend/src/graph/
git commit -m "feat(dashboard): graph-patch reducer + reactflow/dagre deps"
```

---

### Task 9: Node card components

**Files:**
- Create: `dashboard/frontend/src/components/nodes/NodeCard.jsx`
- Test: `dashboard/frontend/src/components/nodes/NodeCard.test.jsx`

**Interfaces:**
- Consumes: a node `{ type, host, data }`.
- Produces: `NodeCard` — a typed, color-coded card. Exposes `NODE_STYLE` map keyed by node type (reused by the canvas for legend/filters).

- [ ] **Step 1: Write the failing test**

```jsx
// dashboard/frontend/src/components/nodes/NodeCard.test.jsx
import { render, screen } from '@testing-library/react'
import { describe, it, expect } from 'vitest'
import NodeCard from './NodeCard'

describe('NodeCard', () => {
  it('renders a reasoning summary', () => {
    render(<NodeCard data={{ type: 'reasoning', host: 'a.x', data: { summary: 'reflected param' } }} />)
    expect(screen.getByText(/reflected param/)).toBeInTheDocument()
  })
  it('renders a tool_run with exit code', () => {
    render(<NodeCard data={{ type: 'tool_run', host: 'a.x', data: { tool: 'httpx', exit: 0 } }} />)
    expect(screen.getByText(/httpx/)).toBeInTheDocument()
  })
})
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd amaterasu/dashboard/frontend && npm test -- NodeCard`
Expected: FAIL — module missing.

- [ ] **Step 3: Implement**

```jsx
// dashboard/frontend/src/components/nodes/NodeCard.jsx
import { Handle, Position } from 'reactflow'

export const NODE_STYLE = {
  target:       { ring: 'border-fuchsia-500', dot: 'bg-fuchsia-400' },
  host:         { ring: 'border-cyan-500',    dot: 'bg-cyan-400' },
  reasoning:    { ring: 'border-violet-500',  dot: 'bg-violet-400' },
  tool_run:     { ring: 'border-sky-500',     dot: 'bg-sky-400' },
  consult:      { ring: 'border-amber-500',   dot: 'bg-amber-400' },
  finding:      { ring: 'border-emerald-500', dot: 'bg-emerald-400' },
  decision:     { ring: 'border-slate-500',   dot: 'bg-slate-400' },
  phase_change: { ring: 'border-slate-600',   dot: 'bg-slate-500' },
}

function body(type, d) {
  if (type === 'reasoning') return d.summary || 'reasoning'
  if (type === 'tool_run') return `${d.tool || 'tool'} → exit ${d.exit}`
  if (type === 'finding') return `${d.vuln_class || 'finding'}${d.confirmed ? ' ✓' : ' ?'}`
  if (type === 'consult') return `consult: ${d.reason || ''}`
  if (type === 'host' || type === 'target') return undefined
  return type
}

export default function NodeCard({ data }) {
  const { type, host, data: d = {} } = data
  const style = NODE_STYLE[type] || NODE_STYLE.decision
  const text = body(type, d)
  return (
    <div className={`rounded-md border ${style.ring} bg-slate-900/90 px-3 py-2 text-xs max-w-[220px]`}>
      <Handle type="target" position={Position.Top} className="!bg-slate-600" />
      <div className="flex items-center gap-2 font-medium text-slate-200">
        <span className={`h-2 w-2 rounded-full ${style.dot}`} />
        {type === 'host' || type === 'target' ? host || d.label : type}
      </div>
      {text && <div className="mt-1 text-slate-400 line-clamp-3">{text}</div>}
      <Handle type="source" position={Position.Bottom} className="!bg-slate-600" />
    </div>
  )
}
```

- [ ] **Step 4: Run test**

Run: `cd amaterasu/dashboard/frontend && npm test -- NodeCard`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add dashboard/frontend/src/components/nodes/
git commit -m "feat(dashboard): typed node cards for the map"
```

---

### Task 10: Map canvas (layout, live patch, side panel) + Map tab

**Files:**
- Create: `dashboard/frontend/src/components/MapView.jsx`
- Create: `dashboard/frontend/src/graph/layout.js`
- Modify: `dashboard/frontend/src/screens/TargetDetail.jsx` (add the `Map` tab)
- Test: `dashboard/frontend/src/graph/layout.test.js`

**Interfaces:**
- Consumes: `fetchGraph` (Task 7), `openEventStream` (existing), `applyEvent` (Task 8), `NodeCard` + `NODE_STYLE` (Task 9).
- Produces: `layoutGraph(graph, mode) -> { nodes, edges }` positioned for React Flow (`mode` = `'dag'` via dagre | `'force'` via simple radial fallback); `MapView` component.

- [ ] **Step 1: Write the failing test (layout is the pure, testable part)**

```javascript
// dashboard/frontend/src/graph/layout.test.js
import { describe, it, expect } from 'vitest'
import { layoutGraph } from './layout'

describe('layoutGraph', () => {
  it('assigns x/y positions to every node in dag mode', () => {
    const g = {
      nodes: [{ id: 'target:x', type: 'target' }, { id: 'host:a.x', type: 'host' }],
      edges: [{ id: 'e', source: 'target:x', target: 'host:a.x', kind: 'containment' }],
    }
    const out = layoutGraph(g, 'dag')
    for (const n of out.nodes) {
      expect(n.position).toBeDefined()
      expect(typeof n.position.x).toBe('number')
      expect(typeof n.position.y).toBe('number')
    }
  })
})
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd amaterasu/dashboard/frontend && npm test -- layout`
Expected: FAIL — module missing.

- [ ] **Step 3: Implement `layout.js`**

```javascript
// dashboard/frontend/src/graph/layout.js
import dagre from 'dagre'

const W = 230, H = 70

export function layoutGraph(graph, mode = 'dag') {
  const rfNodes = graph.nodes.map((n) => ({
    id: n.id, type: 'card', data: n,
    position: { x: 0, y: 0 }, width: W, height: H,
  }))
  const rfEdges = graph.edges.map((e) => ({
    id: e.id, source: e.source, target: e.target,
    animated: e.kind === 'causal',
    style: { stroke: e.kind === 'containment' ? '#334155' : '#7c3aed' },
  }))

  if (mode === 'force') {
    // Simple deterministic radial spread (no physics dep): host index drives angle.
    const hosts = graph.nodes.filter((n) => n.type === 'host')
    const hostAngle = new Map(hosts.map((h, i) => [h.id, (i / Math.max(hosts.length, 1)) * 2 * Math.PI]))
    rfNodes.forEach((n, i) => {
      const a = hostAngle.get(n.id) ?? (i * 0.7)
      const r = n.data.type === 'target' ? 0 : n.data.type === 'host' ? 300 : 520
      n.position = { x: 600 + r * Math.cos(a), y: 400 + r * Math.sin(a) }
    })
    return { nodes: rfNodes, edges: rfEdges }
  }

  const g = new dagre.graphlib.Graph().setGraph({ rankdir: 'TB', nodesep: 40, ranksep: 70 })
  g.setDefaultEdgeLabel(() => ({}))
  rfNodes.forEach((n) => g.setNode(n.id, { width: W, height: H }))
  rfEdges.forEach((e) => g.setEdge(e.source, e.target))
  dagre.layout(g)
  rfNodes.forEach((n) => {
    const p = g.node(n.id)
    n.position = { x: p.x - W / 2, y: p.y - H / 2 }
  })
  return { nodes: rfNodes, edges: rfEdges }
}
```

- [ ] **Step 4: Run the layout test**

Run: `cd amaterasu/dashboard/frontend && npm test -- layout`
Expected: PASS.

- [ ] **Step 5: Implement `MapView.jsx`** (canvas wiring — verified manually in Step 7)

```jsx
// dashboard/frontend/src/components/MapView.jsx
import { useEffect, useMemo, useState } from 'react'
import ReactFlow, { Background, Controls, MiniMap } from 'reactflow'
import 'reactflow/dist/style.css'
import { fetchGraph, openEventStream } from '../api'
import { applyEvent } from '../graph/patch'
import { layoutGraph } from '../graph/layout'
import NodeCard, { NODE_STYLE } from './nodes/NodeCard'

const nodeTypes = { card: NodeCard }
const TYPES = Object.keys(NODE_STYLE)

export default function MapView({ apex }) {
  const [graph, setGraph] = useState({ nodes: [], edges: [] })
  const [mode, setMode] = useState('dag')
  const [hidden, setHidden] = useState(() => new Set())
  const [selected, setSelected] = useState(null)

  useEffect(() => {
    fetchGraph(apex).then(setGraph)
    const ws = openEventStream(apex, (ev) => setGraph((g) => applyEvent(g, ev)))
    return () => ws.close()
  }, [apex])

  const view = useMemo(() => {
    const filtered = {
      nodes: graph.nodes.filter((n) => !hidden.has(n.type)),
      edges: graph.edges,
    }
    const ids = new Set(filtered.nodes.map((n) => n.id))
    filtered.edges = filtered.edges.filter((e) => ids.has(e.source) && ids.has(e.target))
    return layoutGraph(filtered, mode)
  }, [graph, mode, hidden])

  const toggle = (t) => setHidden((h) => {
    const next = new Set(h); next.has(t) ? next.delete(t) : next.add(t); return next
  })

  return (
    <div className="h-[70vh] w-full border border-slate-800 rounded-lg relative">
      <div className="absolute z-10 top-2 left-2 flex flex-wrap gap-1 items-center">
        <button onClick={() => setMode(mode === 'dag' ? 'force' : 'dag')}
                className="text-xs px-2 py-1 bg-slate-800 rounded">
          {mode === 'dag' ? 'Force' : 'DAG'} layout
        </button>
        {TYPES.map((t) => (
          <button key={t} onClick={() => toggle(t)}
                  className={`text-xs px-2 py-1 rounded ${hidden.has(t) ? 'bg-slate-900 text-slate-600' : 'bg-slate-800 text-slate-300'}`}>
            {t}
          </button>
        ))}
      </div>
      <ReactFlow nodes={view.nodes} edges={view.edges} nodeTypes={nodeTypes}
                 onNodeClick={(_, n) => setSelected(n.data)} fitView minZoom={0.1}>
        <Background color="#1e293b" gap={20} />
        <MiniMap pannable zoomable className="!bg-slate-900" />
        <Controls />
      </ReactFlow>
      {selected && (
        <aside className="absolute top-0 right-0 h-full w-80 bg-slate-900/95 border-l border-slate-800 p-4 overflow-auto text-sm">
          <button onClick={() => setSelected(null)} className="text-cyan-400 text-xs mb-2">close ✕</button>
          <h3 className="font-semibold text-slate-200">{selected.type}</h3>
          {selected.host && <p className="text-slate-400">{selected.host}</p>}
          <pre className="mt-2 whitespace-pre-wrap text-slate-300 text-xs">
            {JSON.stringify(selected.data, null, 2)}
          </pre>
        </aside>
      )}
    </div>
  )
}
```

- [ ] **Step 6: Add the Map tab to `TargetDetail.jsx`**

Add the import and a tab. Change the `Tabs` list and render block:

```jsx
import MapView from '../components/MapView'
```

```jsx
      <Tabs tabs={['Hosts', 'Map', 'Timeline', 'Findings']} active={tab} onChange={setTab} />
      {tab === 'Hosts' && <HostsTable subdomains={target.subdomains || []} />}
      {tab === 'Map' && <MapView apex={apex} />}
      {tab === 'Timeline' && <Timeline events={events} />}
      {tab === 'Findings' && <Findings subdomains={target.subdomains || []} />}
```

- [ ] **Step 7: Manual verification**

Run backend + frontend (`uvicorn main:app --port 8000` and `npm run dev`), open a target with events, click **Map**. Verify: nodes render as cards, edges connect host→reasoning→finding, the layout toggle reflows, filter chips hide/show types, clicking a node opens the side panel, and a live run streams new nodes in. Run the full frontend suite:
Run: `cd amaterasu/dashboard/frontend && npm test`
Expected: PASS.

- [ ] **Step 8: Commit**

```bash
git add dashboard/frontend/src/
git commit -m "feat(dashboard): React Flow Map tab — node-web with layout toggle, filters, live patch, side panel"
```

---

### Task 11: Show real per-host status in HostsTable

**Files:**
- Modify: `dashboard/frontend/src/components/HostsTable.jsx`
- Test: `dashboard/frontend/src/components/HostsTable.test.jsx`

**Interfaces:**
- Consumes: subdomain entries now carrying `status` + `phase` (Task 2).

- [ ] **Step 1: Write the failing test**

```jsx
// dashboard/frontend/src/components/HostsTable.test.jsx  (add a case)
import { render, screen } from '@testing-library/react'
import { it, expect } from 'vitest'
import HostsTable from './HostsTable'

it('renders per-host status pill and real phase', () => {
  render(<HostsTable subdomains={[{ host: 'a.x', tier: 'core', tech: [], phase: 'hunt', status: 'running' }]} />)
  expect(screen.getByText('hunt')).toBeInTheDocument()
  expect(screen.getByTestId('status-pill')).toBeInTheDocument()
})
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd amaterasu/dashboard/frontend && npm test -- HostsTable`
Expected: FAIL — no status pill rendered.

- [ ] **Step 3: Implement**

```jsx
import StatusPill from './StatusPill'

export default function HostsTable({ subdomains }) {
  return (
    <table className="w-full text-sm">
      <thead className="text-slate-400 text-left">
        <tr><th className="py-2">Host</th><th>Tier</th><th>Tech</th><th>Phase</th><th>Status</th></tr>
      </thead>
      <tbody>
        {subdomains.map((s) => (
          <tr key={s.host} className="border-t border-slate-800">
            <td className="py-2">{s.host}</td>
            <td>{s.tier}</td>
            <td>{(s.tech || []).join(', ')}</td>
            <td>{s.phase || '—'}</td>
            <td>{s.status ? <StatusPill status={s.status} /> : '—'}</td>
          </tr>
        ))}
      </tbody>
    </table>
  )
}
```

- [ ] **Step 4: Run test**

Run: `cd amaterasu/dashboard/frontend && npm test -- HostsTable`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add dashboard/frontend/src/components/HostsTable.jsx dashboard/frontend/src/components/HostsTable.test.jsx
git commit -m "feat(dashboard): real per-host status pill in HostsTable"
```

---

## SLICE 5 — Steering (async directive queue)

### Task 12: Directive store + `POST /directives`

**Files:**
- Create: `agent/directives.py`
- Modify: `dashboard/backend/main.py` (POST route; allow POST in CORS)
- Test: `agent/tests/test_directives.py`, `dashboard/backend/tests/test_api.py`

**Interfaces:**
- Produces:
  - `directives.append_directive(apex_dir, {seed_host, vuln_class?, hint?, source_node?}) -> dict` — assigns `id` (`d{n}`), `ts`, `status="pending"`, appends to `directives.jsonl`, returns the stored record.
  - `directives.pending(apex_dir) -> list[dict]`.
  - `directives.mark_consumed(apex_dir, directive_id) -> None`.
  - `POST /api/targets/{apex}/directives` body `{seed_host, vuln_class?, hint?, source_node?}` → the stored record.

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_directives.py
from amaterasu.agent import directives

def test_append_and_pending_and_consume(tmp_path):
    rec = directives.append_directive(tmp_path, {"seed_host": "api.x", "vuln_class": "ssti", "hint": "try {{7*7}}"})
    assert rec["id"] == "d0" and rec["status"] == "pending" and rec["ts"]
    assert [d["id"] for d in directives.pending(tmp_path)] == ["d0"]
    directives.mark_consumed(tmp_path, "d0")
    assert directives.pending(tmp_path) == []

def test_ids_are_monotonic(tmp_path):
    directives.append_directive(tmp_path, {"seed_host": "a.x"})
    rec = directives.append_directive(tmp_path, {"seed_host": "b.x"})
    assert rec["id"] == "d1"
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_directives.py -v`
Expected: FAIL — module missing.

- [ ] **Step 3: Implement `agent/directives.py`**

```python
"""Async steering queue: directives.jsonl — the only write path from the
dashboard back into the agent. Append-only; the orchestrator drains pending
records at phase boundaries (scope-gated, fail-closed)."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

_FIELDS = ("seed_host", "vuln_class", "hint", "source_node")


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _path(apex_dir: Path) -> Path:
    return Path(apex_dir) / "directives.jsonl"


def _read(apex_dir: Path) -> list[dict]:
    p = _path(apex_dir)
    if not p.exists():
        return []
    out = []
    for l in p.read_text(encoding="utf-8").splitlines():
        if l.strip():
            try:
                out.append(json.loads(l))
            except json.JSONDecodeError:
                continue
    return out


def append_directive(apex_dir: Path, body: dict) -> dict:
    apex_dir = Path(apex_dir)
    apex_dir.mkdir(parents=True, exist_ok=True)
    existing = _read(apex_dir)
    rec = {"id": f"d{len(existing)}", "ts": _now(), "status": "pending"}
    for k in _FIELDS:
        rec[k] = body.get(k)
    if not rec["seed_host"]:
        raise ValueError("seed_host is required")
    with _path(apex_dir).open("a", encoding="utf-8") as f:
        f.write(json.dumps(rec) + "\n")
    return rec


def pending(apex_dir: Path) -> list[dict]:
    return [d for d in _read(apex_dir) if d.get("status") == "pending"]


def mark_consumed(apex_dir: Path, directive_id: str) -> None:
    apex_dir = Path(apex_dir)
    recs = _read(apex_dir)
    for r in recs:
        if r.get("id") == directive_id:
            r["status"] = "consumed"
    _path(apex_dir).write_text(
        "\n".join(json.dumps(r) for r in recs) + ("\n" if recs else ""), encoding="utf-8")
```

- [ ] **Step 4: Add the POST route**

In `main.py`, allow POST in CORS and add the route:

```python
    app.add_middleware(CORSMiddleware, allow_origins=["http://localhost:5173"],
                       allow_methods=["GET", "POST"], allow_headers=["*"])
```

```python
    from amaterasu.agent import directives as directives_mod

    @app.post("/api/targets/{apex}/directives")
    def post_directive(apex: str, body: dict):
        apex_dir = targets_dir / apex
        if not (apex_dir / "state.json").exists():
            raise HTTPException(status_code=404, detail="apex not found")
        try:
            return directives_mod.append_directive(apex_dir, body)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
```

Add an API test mirroring the existing client pattern:

```python
# dashboard/backend/tests/test_api.py
def test_post_directive(client_and_dir):
    client, tmp = client_and_dir
    (tmp / "x").mkdir(exist_ok=True)
    (tmp / "x" / "state.json").write_text('{"name":"x","subdomains":[]}')
    r = client.post("/api/targets/x/directives", json={"seed_host": "api.x", "vuln_class": "ssti"})
    assert r.status_code == 200 and r.json()["status"] == "pending"
    bad = client.post("/api/targets/x/directives", json={"hint": "no host"})
    assert bad.status_code == 400
```

- [ ] **Step 5: Run tests**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_directives.py dashboard/backend/tests/test_api.py -v`
Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add agent/directives.py dashboard/backend/main.py agent/tests/test_directives.py dashboard/backend/tests/test_api.py
git commit -m "feat(steering): directive queue store + POST /directives"
```

---

### Task 13: Orchestrator drains directives at the hunt boundary

**Files:**
- Modify: `agent/orchestrator.py` (just before the hunt loop)
- Test: `agent/tests/test_orchestrator.py`

**Interfaces:**
- Consumes: `directives.pending` / `mark_consumed` (Task 12); `ScopeGate.allows` (existing, `gate.allows(host) -> bool`); `EventLog.emit`.
- Produces: at hunt start, each pending directive whose `seed_host` is in scope is turned into a prioritized hunt item for that host, emits `directive_consumed`, and is marked consumed. Out-of-scope directives are marked consumed with `directive_rejected` (fail-closed) and never dispatched.

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_orchestrator.py
from amaterasu.agent import directives
from amaterasu.agent.telemetry import parse_events

def test_inscope_directive_is_consumed_and_logged(run_mock_hunt_with_dir):
    """run_mock_hunt_with_dir seeds a directive BEFORE running, with the apex in scope.
    Returns the apex dir."""
    apex_dir = run_mock_hunt_with_dir(directive={"seed_host": "api.acme.com", "vuln_class": "ssti"},
                                      in_scope=["acme.com"])
    assert directives.pending(apex_dir) == []                      # drained
    types = {e["type"] for e in parse_events(apex_dir / "events.jsonl")}
    assert "directive_consumed" in types

def test_out_of_scope_directive_is_rejected(run_mock_hunt_with_dir):
    apex_dir = run_mock_hunt_with_dir(directive={"seed_host": "evil.other.com", "vuln_class": "ssti"},
                                      in_scope=["acme.com"])
    recs = parse_events(apex_dir / "events.jsonl")
    rejected = [e for e in recs if e["type"] == "directive_consumed" and e["detail"].get("rejected")]
    assert rejected, "out-of-scope directive must be logged as rejected"
    assert directives.pending(apex_dir) == []                      # consumed, not left pending
```

> Build `run_mock_hunt_with_dir` in `conftest.py` from the same scaffolding as `run_mock_hunt` (Task 4), calling `directives.append_directive(apex_dir, ...)` before `orchestrator.run(...)` and passing `in_scope`.

- [ ] **Step 2: Run test to verify it fails**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_orchestrator.py -k directive -v`
Expected: FAIL — directives not drained.

- [ ] **Step 3: Implement**

In `run()`, immediately after `_set_phase("triage")`'s block and before the hunt loop begins (where `if "hunt" in phases:`), drain the queue:

```python
    if "hunt" in phases:
        from amaterasu.agent import directives as directives_mod
        for d in directives_mod.pending(apex.dir):
            host = d.get("seed_host")
            in_scope_ok = bool(host) and gate.allows(host)
            elog.emit("directive_consumed", host=host, phase="hunt",
                      detail={"directive_id": d["id"], "seed_host": host,
                              "vuln_class": d.get("vuln_class"),
                              "rejected": not in_scope_ok})
            directives_mod.mark_consumed(apex.dir, d["id"])
            if not in_scope_ok:
                continue   # fail-closed: never dispatch an out-of-scope directive
            # Prioritize this host's hunt with the requested signal.
            sd = apex.subdomain(host)
            suspected = sd.state.get("suspected", [])
            vc = d.get("vuln_class")
            if vc and not any(s.get("vuln_class") == vc for s in suspected):
                suspected.insert(0, {"vuln_class": vc, "confidence": 1.0,
                                     "source": "directive", "hint": d.get("hint")})
                sd.set_suspected(suspected)
            if not any(s["host"] == host for s in apex.state["subdomains"]):
                apex.add_subdomain(host, live=True, tech=[], tier="core")
```

> Confirm the exact name of the hunt-phase guard (`if "hunt" in phases:`) in the current file and place this block at its top, before the per-host iteration. The directive bumps the host's `suspected` so the existing ranking/dispatch picks it up first — no separate dispatch path, so existing budgets still bound it.

- [ ] **Step 4: Run tests**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_orchestrator.py -v` then `cd amaterasu && python3 -m pytest agent/tests -q`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add agent/orchestrator.py agent/tests/
git commit -m "feat(steering): orchestrator drains directives at hunt boundary (scope-gated, fail-closed)"
```

---

### Task 14: Steer button + form (frontend)

**Files:**
- Create: `dashboard/frontend/src/components/SteerForm.jsx`
- Modify: `dashboard/frontend/src/api.js` (add `postDirective`)
- Modify: `dashboard/frontend/src/components/MapView.jsx` (Steer button in the side panel)
- Test: `dashboard/frontend/src/components/SteerForm.test.jsx`

**Interfaces:**
- Consumes: `postDirective(apex, {seed_host, vuln_class, hint, source_node}) -> Promise<record>`.
- Produces: `SteerForm` — prefilled seed host, optional vuln_class + hint, submit → POST; shows a confirmation.

- [ ] **Step 1: Write the failing test**

```jsx
// dashboard/frontend/src/components/SteerForm.test.jsx
import { render, screen, fireEvent, waitFor } from '@testing-library/react'
import { describe, it, expect, vi } from 'vitest'
import SteerForm from './SteerForm'

describe('SteerForm', () => {
  it('submits the prefilled host + entered vuln_class', async () => {
    const onSubmit = vi.fn().mockResolvedValue({ id: 'd0', status: 'pending' })
    render(<SteerForm apex="x" seedHost="api.x" sourceNode="e3" onSubmit={onSubmit} />)
    fireEvent.change(screen.getByPlaceholderText(/vuln class/i), { target: { value: 'ssti' } })
    fireEvent.click(screen.getByText(/steer/i))
    await waitFor(() => expect(onSubmit).toHaveBeenCalledWith('x',
      expect.objectContaining({ seed_host: 'api.x', vuln_class: 'ssti', source_node: 'e3' })))
    expect(await screen.findByText(/queued/i)).toBeInTheDocument()
  })
})
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd amaterasu/dashboard/frontend && npm test -- SteerForm`
Expected: FAIL — module missing.

- [ ] **Step 3: Implement `postDirective` + `SteerForm`**

`api.js`:

```javascript
export async function postDirective(apex, body) {
  const res = await fetch(`${BASE}/api/targets/${encodeURIComponent(apex)}/directives`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body),
  })
  if (!res.ok) throw new Error(`postDirective failed: ${res.status}`)
  return res.json()
}
```

```jsx
// dashboard/frontend/src/components/SteerForm.jsx
import { useState } from 'react'

export default function SteerForm({ apex, seedHost, sourceNode, onSubmit }) {
  const [vulnClass, setVulnClass] = useState('')
  const [hint, setHint] = useState('')
  const [queued, setQueued] = useState(false)
  const [err, setErr] = useState(null)

  async function submit() {
    setErr(null)
    try {
      await onSubmit(apex, { seed_host: seedHost, vuln_class: vulnClass || undefined,
                             hint: hint || undefined, source_node: sourceNode })
      setQueued(true)
    } catch (e) { setErr(String(e)) }
  }

  if (queued) return <p className="text-emerald-400 text-xs mt-3">Directive queued ✓ (drains next hunt phase)</p>
  return (
    <div className="mt-3 border-t border-slate-800 pt-3 space-y-2">
      <p className="text-slate-400 text-xs">Steer hunt on <span className="text-slate-200">{seedHost}</span></p>
      <input className="w-full bg-slate-800 rounded px-2 py-1 text-xs" placeholder="vuln class (e.g. ssti)"
             value={vulnClass} onChange={(e) => setVulnClass(e.target.value)} />
      <input className="w-full bg-slate-800 rounded px-2 py-1 text-xs" placeholder="hint (optional)"
             value={hint} onChange={(e) => setHint(e.target.value)} />
      <button onClick={submit} className="text-xs px-3 py-1 bg-cyan-700 rounded">Steer →</button>
      {err && <p className="text-red-400 text-xs">{err}</p>}
    </div>
  )
}
```

- [ ] **Step 4: Wire it into the side panel of `MapView.jsx`**

Import and render in the `<aside>` when the selected node has a host:

```jsx
import SteerForm from './SteerForm'
import { postDirective } from '../api'
```

Inside `<aside>`, after the `<pre>`:

```jsx
          {selected.host && (
            <SteerForm apex={apex} seedHost={selected.host} sourceNode={selected.id} onSubmit={postDirective} />
          )}
```

> `selected` is `n.data` (the node record); ensure the node carries `id`. In `layout.js` the React Flow node `id` equals `n.id`; pass it through by reading `selected.id` — update the `onNodeClick` handler to `setSelected({ ...n.data, id: n.id })`.

- [ ] **Step 5: Run tests + manual check**

Run: `cd amaterasu/dashboard/frontend && npm test`
Expected: PASS. Manually: click a host/finding node → side panel shows Steer form → submit → "queued"; confirm `targets/<apex>/directives.jsonl` gained a pending record.

- [ ] **Step 6: Commit**

```bash
git add dashboard/frontend/src/
git commit -m "feat(steering): Steer form in the map side panel -> POST directive"
```

---

### Task 15: Docs + full-suite green

**Files:**
- Modify: `dashboard/README.md` (Map tab + steering blurb)
- Modify: `CLAUDE.md` (one line: dashboard now serves `/graph` + accepts directives)

- [ ] **Step 1: Update `dashboard/README.md`**

Add a section:

```markdown
## Map (node-web)

The **Map** tab renders the hunt as an Obsidian-style node-web derived from
`events.jsonl` (`GET /api/targets/<apex>/graph`): host → reasoning → tool_run →
finding, with causal links. Toggle DAG⇄Force layout, filter by node type, click a
node for full detail. From a host/finding node, **Steer** queues a directive
(`POST /api/targets/<apex>/directives` → `directives.jsonl`) that the orchestrator
drains at the next hunt phase (scope-gated, fail-closed).
```

- [ ] **Step 2: Update `CLAUDE.md` layout note**

Under the dashboard/MCP area, add one line: `dashboard/ serves the derived graph (/graph) and accepts steering directives (directives.jsonl, drained at the hunt boundary).`

- [ ] **Step 3: Run the full suite**

Run:
```bash
cd amaterasu && python3 -m pytest agent/tests dashboard/backend/tests -q
cd dashboard/frontend && npm test
```
Expected: all PASS.

- [ ] **Step 4: Commit**

```bash
git add dashboard/README.md CLAUDE.md
git commit -m "docs: map node-web + steering directives"
```

---

## SLICE 6 — Cost + loop-waste observability (added 2026-06-29; runs RIGHT AFTER Slice 1)

> Execution order override: after Task 2, run Tasks **17 → 16 → 18** (DeepSeek FIRST —
> it is the primary/default provider; Claude second), THEN resume at Task 3.
> Motivated by a snapchat run that spent ~$1.5 with no progress and no way to see where
> it went. 6C (consult `cache_hit` flag) folds into Task 5.

### Task 16: `llm_call` telemetry from ClaudeCodeProvider

**Files:**
- Modify: `agent/provider.py` (`ClaudeCodeProvider.complete`)
- Test: `agent/tests/test_provider.py`

**Interfaces:**
- Consumes: `EventLog.emit` (Task 1); the parsed `obj` from `claude -p --output-format json`.
- Produces: an `llm_call` event per successful completion, `detail={model, input_tokens, output_tokens, cost_usd, num_turns}`, with `phase`/`host` taken from the event_log position.

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_provider.py  (add)
import json
from types import SimpleNamespace
from amaterasu.agent.provider import ClaudeCodeProvider

class _RecLog:
    def __init__(self): self.events = []; self._current_phase = "hunt"; self._current_host = "api.x"
    def emit(self, type, *, host=None, phase=None, detail=None, parent=None):
        self.events.append({"type": type, "host": host, "phase": phase, "detail": detail or {}})
        return f"e{len(self.events)-1}"

def test_complete_emits_llm_call_with_cost_and_tokens(monkeypatch):
    log = _RecLog()
    prov = ClaudeCodeProvider(event_log=log)
    fake_stdout = json.dumps({"is_error": False, "result": "ok",
                              "total_cost_usd": 0.0123, "num_turns": 4,
                              "usage": {"input_tokens": 1500, "output_tokens": 300}})
    monkeypatch.setattr("amaterasu.agent.provider.subprocess.run",
                        lambda *a, **k: SimpleNamespace(stdout=fake_stdout, stderr="", returncode=0))
    out = prov.complete("hi", model="claude-opus-4-8")
    assert out == "ok"
    calls = [e for e in log.events if e["type"] == "llm_call"]
    assert len(calls) == 1
    d = calls[0]["detail"]
    assert d["cost_usd"] == 0.0123 and d["num_turns"] == 4
    assert d["input_tokens"] == 1500 and d["output_tokens"] == 300
    assert d["model"] == "claude-opus-4-8"
    assert calls[0]["phase"] == "hunt" and calls[0]["host"] == "api.x"
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest agent/tests/test_provider.py -k emits_llm_call -v`
Expected: FAIL — no `llm_call` event.

- [ ] **Step 3: Implement**

Add a helper to `ClaudeCodeProvider` and call it on the success path of `complete` (just before `return result`):

```python
    def _emit_llm_call(self, model: str, obj: dict) -> None:
        if self.event_log is None:
            return
        usage = obj.get("usage") or {}
        self.event_log.emit("llm_call",
                            host=getattr(self.event_log, "_current_host", None),
                            phase=getattr(self.event_log, "_current_phase", None),
                            detail={"model": model,
                                    "input_tokens": usage.get("input_tokens"),
                                    "output_tokens": usage.get("output_tokens"),
                                    "cost_usd": obj.get("total_cost_usd"),
                                    "num_turns": obj.get("num_turns")})
```

In `complete`, after the `is_error` guard and computing `result`, before the limit-marker
check's `return`, emit on the genuine-result path. Place the call so it fires only for a
real completion (not for limit/error short-circuits):

```python
        result = obj.get("result") or ""
        marker = _matched_marker(result)
        if marker:
            self._emit_limit(marker)
            return ""
        self._emit_llm_call(model, obj)
        return result
```

- [ ] **Step 4: Run tests**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest agent/tests/test_provider.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add agent/provider.py agent/tests/test_provider.py
git commit -m "feat(telemetry): llm_call cost/token events from ClaudeCodeProvider"
```

---

### Task 17: `llm_call` token accounting for the DeepSeek provider (default)

**Files:**
- Modify: `agent/deepseek/agent_loop.py` (`run_loop` accumulates per-turn usage)
- Modify: `agent/deepseek/provider.py` (`complete` emits `llm_call`)
- Test: `agent/deepseek/tests/test_agent_loop.py` (or the existing loop test module), `agent/deepseek/tests/test_provider.py`

**Interfaces:**
- Consumes: `EventLog.emit` (Task 1).
- Produces:
  - `run_loop(create_fn, executor, messages, *, max_turns, timeout, extract_json=…, usage_sink=None) -> str` — when `usage_sink` is a list, append each turn's `usage` object to it (no behavior change when `None`).
  - DeepSeek `complete` emits one `llm_call` event summing `usage_sink` (`detail={model, input_tokens, output_tokens, cost_usd: None, num_turns}`; DeepSeek's API has no per-call USD, so `cost_usd` is `None` and tokens carry the signal).

- [ ] **Step 1: Write the failing test (run_loop accumulation)**

```python
# agent/deepseek/tests/test_agent_loop.py  (add)
from types import SimpleNamespace
from amaterasu.agent.deepseek.agent_loop import run_loop

class _Exec:
    def execute(self, name, args): return "tool-result"

def test_run_loop_collects_usage_per_turn():
    # Turn 1: a tool call (usage 10/5); Turn 2: final text (usage 8/4).
    msgs = [
        SimpleNamespace(content=None, usage=SimpleNamespace(prompt_tokens=10, completion_tokens=5),
                        tool_calls=[SimpleNamespace(id="t1",
                            function=SimpleNamespace(name="shell", arguments="{}"))]),
        SimpleNamespace(content="done", usage=SimpleNamespace(prompt_tokens=8, completion_tokens=4),
                        tool_calls=None),
    ]
    seq = iter(msgs)
    sink = []
    out = run_loop(lambda m: next(seq), _Exec(), [{"role": "user", "content": "x"}],
                   max_turns=5, timeout=600, usage_sink=sink)
    assert out == "done"
    assert [(u.prompt_tokens, u.completion_tokens) for u in sink] == [(10, 5), (8, 4)]
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest agent/deepseek/tests/test_agent_loop.py -k collects_usage -v`
Expected: FAIL — `run_loop` has no `usage_sink` param.

- [ ] **Step 3: Implement `run_loop` accumulation**

Add the optional `usage_sink` param and append each turn's usage when present:

```python
def run_loop(create_fn, executor, messages, *, max_turns, timeout,
             extract_json=_extract_json, usage_sink=None):
    start = time.monotonic()
    last_text = ""
    for _ in range(max_turns):
        if time.monotonic() - start > timeout:
            break
        msg = create_fn(messages)
        messages.append(msg)
        if usage_sink is not None:
            u = getattr(msg, "usage", None)
            if u is not None:
                usage_sink.append(u)
        tool_calls = getattr(msg, "tool_calls", None)
        if tool_calls:
            for tc in tool_calls:
                try:
                    args = json.loads(tc.function.arguments or "{}")
                except json.JSONDecodeError:
                    args = {}
                result = executor.execute(tc.function.name, args)
                messages.append({"role": "tool", "tool_call_id": tc.id, "content": result})
            continue
        return msg.content or ""
    return last_text
```

> Note: `_make_create_fn` must return a `msg` that carries `usage`. Read it; if it
> currently returns `resp.choices[0].message` (no usage), attach it:
> `m = resp.choices[0].message; m.usage = resp.usage; return m`. If `usage` is already
> present on the returned object, no change is needed there.

- [ ] **Step 4: Write the provider emit test**

```python
# agent/deepseek/tests/test_provider.py  (add)
from types import SimpleNamespace
from amaterasu.agent.deepseek.provider import DeepSeekProvider  # match the real class name

class _RecLog:
    def __init__(self): self.events = []; self._current_phase = "hunt"; self._current_host = "api.x"
    def emit(self, type, *, host=None, phase=None, detail=None, parent=None):
        self.events.append({"type": type, "detail": detail or {}}); return "e0"

def test_complete_emits_llm_call_summed(monkeypatch):
    log = _RecLog()
    prov = DeepSeekProvider(event_log=log)   # match the real ctor kwarg for the log
    # Patch run_loop to fill the sink and return text.
    def fake_run_loop(create_fn, executor, messages, *, max_turns, timeout, usage_sink=None, **kw):
        if usage_sink is not None:
            usage_sink.append(SimpleNamespace(prompt_tokens=100, completion_tokens=40))
            usage_sink.append(SimpleNamespace(prompt_tokens=50, completion_tokens=20))
        return "result"
    monkeypatch.setattr("amaterasu.agent.deepseek.provider.run_loop", fake_run_loop)
    out = prov.complete("hi", model="deepseek-chat")
    assert out == "result"
    calls = [e for e in log.events if e["type"] == "llm_call"]
    assert len(calls) == 1
    assert calls[0]["detail"]["input_tokens"] == 150
    assert calls[0]["detail"]["output_tokens"] == 60
    assert calls[0]["detail"]["model"] == "deepseek-chat"
```

> Match `DeepSeekProvider`'s real class name and the event-log ctor kwarg (read
> `agent/deepseek/provider.py` — the limit-log uses `self._event_log`; the ctor kwarg is
> `event_log`). Adjust the import/imported-symbol for `run_loop` to the name the provider
> module actually binds.

- [ ] **Step 5: Implement the provider emit**

In `DeepSeekProvider.complete`, pass a `usage_sink`, sum it, emit `llm_call`:

```python
    def complete(self, prompt, *, model, max_turns=40, timeout=600, tools_on=False, thinking=None):
        tools = self._executor.schemas()
        create_fn = self._make_create_fn(model, tools, thinking)
        messages = [{"role": "user", "content": prompt}]
        usage_sink = []
        try:
            text = run_loop(create_fn, self._executor, messages,
                            max_turns=max_turns, timeout=timeout, usage_sink=usage_sink)
        except LimitHit as exc:
            self._emit_limit(str(exc))
            return ""
        self._emit_llm_call(model, usage_sink)
        return text

    def _emit_llm_call(self, model, usage_sink):
        if self._event_log is None:
            return
        in_tok = sum(getattr(u, "prompt_tokens", 0) or 0 for u in usage_sink)
        out_tok = sum(getattr(u, "completion_tokens", 0) or 0 for u in usage_sink)
        self._event_log.emit("llm_call",
                             host=getattr(self._event_log, "_current_host", None),
                             phase=getattr(self._event_log, "_current_phase", None),
                             detail={"model": model, "input_tokens": in_tok,
                                     "output_tokens": out_tok, "cost_usd": None,
                                     "num_turns": len(usage_sink)})
```

- [ ] **Step 6: Run tests**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest agent/deepseek/tests -v`
Expected: PASS.

- [ ] **Step 7: Commit**

```bash
git add agent/deepseek/agent_loop.py agent/deepseek/provider.py agent/deepseek/tests/
git commit -m "feat(telemetry): llm_call token accounting for the DeepSeek provider"
```

---

### Task 18: No-progress loop guard (detect + hard cap)

**Files:**
- Modify: `agent/config.py` (add `NO_PROGRESS_CAP`)
- Modify: `agent/orchestrator.py` (worklist loop)
- Test: `agent/tests/test_orchestrator.py`

**Interfaces:**
- Consumes: `EventLog.emit`; the hunt result (`hres`) and whether a candidate was added.
- Produces: a `loop_detected` event (`detail={reason, consecutive, phase, host}`) and an early `break` of the worklist when consecutive no-progress iterations reach `NO_PROGRESS_CAP`.

A no-progress iteration = the hunt agent returned empty/error (`not hres.get("raw")`) OR
added no new candidate. This catches the rate-limit empty-spin and unproductive churn
that burned tokens, without misfiring on healthy `analyst→hunt` per-item structure.

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_orchestrator.py
from amaterasu.agent.telemetry import parse_events

def test_worklist_breaks_after_consecutive_no_progress(run_mock_hunt_empty):
    """run_mock_hunt_empty drives a hunt where the hunt agent returns empty (rate-limited)
    for EVERY worklist item, across a worklist longer than NO_PROGRESS_CAP.
    Returns the apex dir."""
    apex_dir = run_mock_hunt_empty(worklist_len=20)
    recs = parse_events(apex_dir / "events.jsonl")
    loops = [e for e in recs if e["type"] == "loop_detected"]
    assert loops, "expected a loop_detected event after repeated no-progress hunts"
    # Far fewer than 20 hunt phase-changes — the guard broke the worklist early.
    hunt_starts = [e for e in recs if e["type"] == "phase_change" and e["detail"].get("new") == "hunt"]
    assert len(hunt_starts) <= loops[0]["detail"]["consecutive"] + 2
```

> Build `run_mock_hunt_empty` in `conftest.py` from the same scaffolding as
> `run_mock_hunt` (Task 4): a FakeProvider whose hunt responses are all empty strings,
> and a seeded surface/worklist of length `worklist_len`.

- [ ] **Step 2: Run test to verify it fails**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest agent/tests/test_orchestrator.py -k breaks_after_consecutive -v`
Expected: FAIL — no guard, worklist runs all 20.

- [ ] **Step 3: Add the cap to `agent/config.py`**

```python
# Loop guard: break the worklist after this many consecutive no-progress hunt
# iterations (empty/error LLM result or no new candidate) — stops rate-limit spin
# and unproductive churn from silently burning tokens.
NO_PROGRESS_CAP = 5
```

- [ ] **Step 4: Implement the guard in the worklist loop**

Import `NO_PROGRESS_CAP` where the other config constants are imported. Initialize
`no_progress = 0` just before `for item in worklist:` (per host). Inside the loop, after
the hunt agent returns and candidates are processed, update the counter and break:

```python
            cands_before = len(sd.state.get("candidates", []))
            # ... existing hunt dispatch + candidate handling ...
            made_progress = bool(hres.get("raw")) and len(sd.state.get("candidates", [])) > cands_before
            if made_progress:
                no_progress = 0
            else:
                no_progress += 1
                if no_progress >= NO_PROGRESS_CAP:
                    elog.emit("loop_detected", host=sub["host"], phase="hunt",
                              detail={"reason": "consecutive_no_progress",
                                      "consecutive": no_progress, "phase": "hunt",
                                      "host": sub["host"]})
                    break
```

> Place `cands_before` capture immediately before the hunt dispatch and the
> progress check after the candidate-handling block (after the `for cand in cands:`
> loop completes), so a real new candidate resets the counter. Confirm the exact
> variable names (`hres`, `sd`, `sub`) against the current worklist body before editing.

- [ ] **Step 5: Run tests**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest agent/tests/test_orchestrator.py -v` then `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest agent/tests -q`
Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add agent/config.py agent/orchestrator.py agent/tests/test_orchestrator.py
git commit -m "feat(orchestrator): no-progress loop guard — cap worklist spin, emit loop_detected"
```

---

## SLICE 7 — Tool telemetry, durable consult dedup, cost/flow analysis (added 2026-06-29)

> Execution order: after Task 18, run **19 → 20 → 21**, THEN resume at Task 3.
> **Task 5 (consult event) is SUPERSEDED by Task 20** — skip it; Task 20 emits the
> consult event with the `cache_hit` flag and the durable cache together.

### Task 19: `tool_call` telemetry in the DeepSeek ToolExecutor

**Files:**
- Modify: `agent/deepseek/tools.py` (`ToolExecutor.__init__`, `execute`)
- Modify: `agent/deepseek/provider.py` (pass `event_log` into `ToolExecutor`)
- Test: `agent/deepseek/tests/test_tools.py`

**Interfaces:**
- Consumes: `EventLog.emit` (Task 1).
- Produces: `ToolExecutor(gate, *, mcp_bridge=None, allowed=None, timeout=…, shell_exec=None, event_log=None)` — emits one `tool_call` event per `execute()`, `detail={tool, ok, duration_ms, result_len, args_summary}`, host/phase from the event-log position. No-op when `event_log` is None.

- [ ] **Step 1: Write the failing test**

```python
# agent/deepseek/tests/test_tools.py  (add)
import time
from amaterasu.agent.deepseek.tools import ToolExecutor
from amaterasu.agent.scope_gate import ScopeGate

class _RecLog:
    def __init__(self): self.events = []; self._current_phase = "hunt"; self._current_host = "api.x"
    def emit(self, type, *, host=None, phase=None, detail=None, parent=None):
        self.events.append({"type": type, "host": host, "phase": phase, "detail": detail or {}})
        return f"e{len(self.events)-1}"

def test_execute_emits_tool_call_event():
    log = _RecLog()
    ex = ToolExecutor(ScopeGate(["x.com"], []), shell_exec=lambda c: "output-text", event_log=log)
    out = ex.execute("shell", {"command": "echo hi"})
    calls = [e for e in log.events if e["type"] == "tool_call"]
    assert len(calls) == 1
    d = calls[0]["detail"]
    assert d["tool"] == "shell" and d["ok"] is True
    assert d["result_len"] == len("output-text")
    assert calls[0]["phase"] == "hunt" and calls[0]["host"] == "api.x"

def test_execute_tool_call_marks_error_not_ok():
    log = _RecLog()
    def boom(c): raise RuntimeError("nope")
    ex = ToolExecutor(ScopeGate(["x.com"], []), shell_exec=boom, event_log=log)
    ex.execute("shell", {"command": "echo hi"})   # catch-all turns it into an ERROR string
    d = [e for e in log.events if e["type"] == "tool_call"][0]["detail"]
    assert d["ok"] is False
```

> The repo's `ToolExecutor.execute` already wraps `_execute` in a catch-all that returns
> an `ERROR: …` string (pre-existing resilience layer). Use that: `ok = not
> result.startswith("ERROR:")`. Confirm the exact ctor params from the file before editing
> (`gate` is positional; `mcp_bridge/allowed/timeout/shell_exec` are keyword).

- [ ] **Step 2: Run test to verify it fails**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest agent/deepseek/tests/test_tools.py -k tool_call -v`
Expected: FAIL — no `tool_call` event / ctor has no `event_log`.

- [ ] **Step 3: Implement**

Add `event_log=None` to `ToolExecutor.__init__` (store `self._event_log = event_log`).
Wrap `execute` so it times and emits around the existing catch-all:

```python
    def execute(self, name: str, args: dict) -> str:
        start = time.monotonic()
        try:
            result = self._execute(name, args)
        except Exception as e:  # noqa: BLE001 — deliberate catch-all resilience layer
            result = f"ERROR: tool '{name}' failed: {type(e).__name__}: {e}"
        if self._event_log is not None:
            self._event_log.emit("tool_call",
                                 host=getattr(self._event_log, "_current_host", None),
                                 phase=getattr(self._event_log, "_current_phase", None),
                                 detail={"tool": name,
                                         "ok": not result.startswith("ERROR:"),
                                         "duration_ms": int((time.monotonic() - start) * 1000),
                                         "result_len": len(result),
                                         "args_summary": str(args)[:120]})
        return result
```

In `agent/deepseek/provider.py`, pass the log when constructing the executor (line ~48):

```python
        self._executor = ToolExecutor(self._gate, mcp_bridge=self._bridge,
                                      ..., event_log=event_log)
```

(Keep the other existing kwargs unchanged; only add `event_log=event_log`.)

- [ ] **Step 4: Run tests**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest agent/deepseek/tests -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add agent/deepseek/tools.py agent/deepseek/provider.py agent/deepseek/tests/test_tools.py
git commit -m "feat(telemetry): tool_call events from the DeepSeek ToolExecutor (mid-hunt tool usage)"
```

---

### Task 20: Durable consult cache + `cache_hit` flag (supersedes Task 5)

**Files:**
- Modify: `agent/consult.py` (`ConsultLedger` durable load/save)
- Modify: `agent/orchestrator.py` (`_run_consult`: cache_get before dispatch, cache_put after, emit `consult` with `cache_hit`)
- Test: `agent/tests/test_consult.py`

**Interfaces:**
- Consumes: `EventLog.emit`; `situation_key` (existing).
- Produces:
  - `ConsultLedger(live_hosts, *, per_lead=…, cache_path: Path | None = None)` — when `cache_path` is given, `__init__` loads the JSON cache from it and `cache_put` writes through to it (durable across process restarts). When `None`, behaves exactly as today (in-memory only).
  - a `consult` event in `_run_consult`: `detail={reason, advice_summary, leads, cache_hit}`.

- [ ] **Step 1: Write the failing tests**

```python
# agent/tests/test_consult.py  (add)
import json
from amaterasu.agent.consult import ConsultLedger

def test_consult_cache_persists_across_instances(tmp_path):
    p = tmp_path / "consult-cache.json"
    req = {"host": "map.x", "vuln_class": "ssrf", "signal": "param url= reflected"}
    led1 = ConsultLedger(10, cache_path=p)
    assert led1.cache_get(req) is None
    led1.cache_put(req, {"advice": "try gopher"})
    # a NEW ledger over the same path (simulates a session restart) sees the advice
    led2 = ConsultLedger(10, cache_path=p)
    assert led2.cache_get(req) == {"advice": "try gopher"}

def test_consult_cache_none_path_is_in_memory_only(tmp_path):
    req = {"host": "a.x", "vuln_class": "xss", "signal": "s"}
    led = ConsultLedger(10)                     # no path
    led.cache_put(req, {"advice": "x"})
    assert ConsultLedger(10).cache_get(req) is None   # nothing persisted
```

> For the orchestrator-side `consult` event with `cache_hit`, add (or extend) a test in
> the same module using the existing consult-flow scaffolding: drive a hunt where the
> hunter requests a consult, assert a `consult` event is emitted with a `cache_hit`
> boolean, and that a SECOND identical request in the same run emits `cache_hit: true`.
> Reuse the module's existing FakeProvider consult script — do not invent a new provider.

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest agent/tests/test_consult.py -k "persists or in_memory or cache_hit" -v`
Expected: FAIL.

- [ ] **Step 3: Implement durable cache in `ConsultLedger`**

```python
import json
from pathlib import Path

class ConsultLedger:
    def __init__(self, live_hosts: int, *, per_lead: int = CONSULT_PER_LEAD,
                 cache_path: Path | None = None):
        self.remaining = consult_budget(live_hosts)
        self._per_lead = per_lead
        self._lead_counts: dict[str, int] = {}
        self._cache_path = Path(cache_path) if cache_path else None
        self._cache: dict[str, dict] = {}
        if self._cache_path and self._cache_path.exists():
            try:
                self._cache = json.loads(self._cache_path.read_text(encoding="utf-8"))
            except (json.JSONDecodeError, OSError):
                self._cache = {}   # corrupt/unreadable cache → start empty, never crash

    # admit / record unchanged

    def cache_get(self, req: dict):
        return self._cache.get(situation_key(req))

    def cache_put(self, req: dict, advice: dict) -> None:
        self._cache[situation_key(req)] = advice
        if self._cache_path:
            try:
                self._cache_path.parent.mkdir(parents=True, exist_ok=True)
                self._cache_path.write_text(json.dumps(self._cache), encoding="utf-8")
            except OSError:
                pass   # durability is best-effort; never block the hunt
```

- [ ] **Step 4: Wire orchestrator — durable path + cache_hit + consult event**

Read `_run_consult` and the `ConsultLedger(...)` construction in `run()` first. Then:
1. Where the ledger is built, pass `cache_path=apex.dir / "consult-cache.json"`.
2. In `_run_consult`, before dispatching the senior, check `cached = ledger.cache_get(req)`. Emit the `consult` event with `cache_hit=bool(cached)`; if cached, reuse it instead of dispatching opus. After a real dispatch, `ledger.cache_put(req, advice)`.
3. The `consult` event shape: `detail={"reason": req.get("reason"), "advice_summary": <≤200 chars>, "leads": [...], "cache_hit": bool(cached)}`.

> Adjust local variable names to what `_run_consult` actually binds. The event shape +
> `cache_hit` + durable cache_path are the contract.

- [ ] **Step 5: Run tests**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest agent/tests/test_consult.py -v` then `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest agent/tests -q`
Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add agent/consult.py agent/orchestrator.py agent/tests/test_consult.py
git commit -m "feat(consult): durable advice cache across sessions + cache_hit on consult event"
```

---

### Task 21: Cost/flow analysis bridge

**Files:**
- Create: `agent/cost_report.py`
- Test: `agent/tests/test_cost_report.py`

**Interfaces:**
- Consumes: `telemetry.parse_events` (Task 2); `llm_call` / `tool_call` / `loop_detected` / `phase_change` events.
- Produces:
  - `analyze_run(events) -> dict` with keys: `cost_by_phase` (sum cost_usd + token totals per phase), `cost_by_host`, `tool_frequency` (Counter of tool name → count + total duration_ms), `loop_incidents` (list of loop_detected details), `phase_fanout` (count of phase_change into each phase), `top_calls` (the N highest-cost/most-turns llm_calls).
  - CLI `python3 -m amaterasu.agent.cost_report <apex>` printing a readable summary (a `main()` that reads `targets/<apex>/events.jsonl`).

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_cost_report.py
from amaterasu.agent.cost_report import analyze_run

EVENTS = [
    {"type": "llm_call", "phase": "hunt", "host": "a.x", "detail": {"cost_usd": 0.02, "input_tokens": 100, "output_tokens": 50, "num_turns": 6}},
    {"type": "llm_call", "phase": "triage", "host": "b.x", "detail": {"cost_usd": 0.01, "input_tokens": 40, "output_tokens": 10, "num_turns": 2}},
    {"type": "tool_call", "phase": "hunt", "host": "a.x", "detail": {"tool": "shell", "ok": True, "duration_ms": 120}},
    {"type": "tool_call", "phase": "hunt", "host": "a.x", "detail": {"tool": "shell", "ok": True, "duration_ms": 80}},
    {"type": "loop_detected", "phase": "hunt", "host": "a.x", "detail": {"reason": "consecutive_no_progress", "consecutive": 5}},
    {"type": "phase_change", "detail": {"new": "hunt"}},
    {"type": "phase_change", "detail": {"new": "hunt"}},
]

def test_analyze_run_aggregates():
    r = analyze_run(EVENTS)
    assert round(r["cost_by_phase"]["hunt"]["cost_usd"], 4) == 0.02
    assert r["cost_by_phase"]["hunt"]["input_tokens"] == 100
    assert r["tool_frequency"]["shell"]["count"] == 2
    assert r["tool_frequency"]["shell"]["duration_ms"] == 200
    assert len(r["loop_incidents"]) == 1
    assert r["phase_fanout"]["hunt"] == 2
    assert r["top_calls"][0]["detail"]["cost_usd"] == 0.02
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest agent/tests/test_cost_report.py -v`
Expected: FAIL — module missing.

- [ ] **Step 3: Implement**

```python
# agent/cost_report.py
"""Turn a run's events.jsonl into a cost/flow optimization picture — which phases
and hosts cost the most, which tools the agent actually used, where it looped, and
how phases fanned out. Pure aggregation; feeds the (deferred) refinement effort."""
from __future__ import annotations

import sys
from collections import Counter, defaultdict
from pathlib import Path


def analyze_run(events: list[dict]) -> dict:
    cost_by_phase: dict[str, dict] = defaultdict(lambda: {"cost_usd": 0.0, "input_tokens": 0, "output_tokens": 0, "calls": 0})
    cost_by_host: dict[str, dict] = defaultdict(lambda: {"cost_usd": 0.0, "input_tokens": 0, "output_tokens": 0, "calls": 0})
    tool_freq: dict[str, dict] = defaultdict(lambda: {"count": 0, "duration_ms": 0})
    loop_incidents: list[dict] = []
    phase_fanout: Counter = Counter()
    llm_calls: list[dict] = []

    for ev in events:
        t = ev.get("type")
        d = ev.get("detail") or {}
        if t == "llm_call":
            llm_calls.append(ev)
            for bucket, key in ((cost_by_phase, ev.get("phase")), (cost_by_host, ev.get("host"))):
                b = bucket[key or "—"]
                b["cost_usd"] += d.get("cost_usd") or 0.0
                b["input_tokens"] += d.get("input_tokens") or 0
                b["output_tokens"] += d.get("output_tokens") or 0
                b["calls"] += 1
        elif t == "tool_call":
            f = tool_freq[d.get("tool", "?")]
            f["count"] += 1
            f["duration_ms"] += d.get("duration_ms") or 0
        elif t == "loop_detected":
            loop_incidents.append(d)
        elif t == "phase_change":
            phase_fanout[d.get("new")] += 1

    top_calls = sorted(llm_calls,
                       key=lambda e: ((e.get("detail") or {}).get("cost_usd") or 0.0,
                                      (e.get("detail") or {}).get("num_turns") or 0),
                       reverse=True)[:10]
    return {
        "cost_by_phase": {k: v for k, v in cost_by_phase.items()},
        "cost_by_host": {k: v for k, v in cost_by_host.items()},
        "tool_frequency": {k: v for k, v in tool_freq.items()},
        "loop_incidents": loop_incidents,
        "phase_fanout": dict(phase_fanout),
        "top_calls": top_calls,
    }


def _format(report: dict) -> str:
    lines = ["== cost by phase =="]
    for ph, v in sorted(report["cost_by_phase"].items(), key=lambda kv: kv[1]["cost_usd"], reverse=True):
        lines.append(f"  {ph:14} ${v['cost_usd']:.4f}  in={v['input_tokens']} out={v['output_tokens']} calls={v['calls']}")
    lines.append("== tool frequency ==")
    for tool, v in sorted(report["tool_frequency"].items(), key=lambda kv: kv[1]["count"], reverse=True):
        lines.append(f"  {tool:18} {v['count']}x  {v['duration_ms']}ms")
    lines.append(f"== loop incidents: {len(report['loop_incidents'])} ==")
    lines.append("== phase fanout ==")
    for ph, c in sorted(report["phase_fanout"].items(), key=lambda kv: kv[1], reverse=True):
        lines.append(f"  {str(ph):14} {c}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    from amaterasu.agent.config import TARGETS_DIR
    from amaterasu.agent.telemetry import parse_events
    argv = argv if argv is not None else sys.argv[1:]
    if not argv:
        print("usage: python3 -m amaterasu.agent.cost_report <apex>")
        return 2
    events = parse_events(Path(TARGETS_DIR) / argv[0] / "events.jsonl")
    print(_format(analyze_run(events)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
```

- [ ] **Step 4: Run tests**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest agent/tests/test_cost_report.py -v`
Expected: PASS.

- [ ] **Step 5: Smoke the CLI on the real snapchat run**

Run: `cd /home/lucas/projects/bug-bounty && python3 -m amaterasu.agent.cost_report snapchat.com`
Expected: a readable cost/tool/loop/fanout summary (older events lack `llm_call`, so cost is sparse — that's fine; the structure is what matters).

- [ ] **Step 6: Commit**

```bash
git add agent/cost_report.py agent/tests/test_cost_report.py
git commit -m "feat(analysis): cost_report — per-phase/host cost, tool frequency, loops, fanout"
```

---

### Task 22: First-run wide-tier guard (fail-closed)

**Files:**
- Modify: `agent/orchestrator.py` (`_build_parser` add flag; `main` guard; new `_is_first_run`)
- Test: `agent/tests/test_orchestrator.py`

**Why:** the snapchat run processed `--tier all` on a fresh 380-host program — a known
expensive mistake (the project rule is: core first, widen later). The CLI default is
already `core`; this guard stops an *explicit* `--tier all|internal` on a program that
has not been fingerprinted yet, unless the operator consciously overrides.

**Interfaces:**
- Produces:
  - `_is_first_run(apex_dir: Path) -> bool` — True if the apex dir is missing OR no
    per-host `state.json` under it has a non-empty `fingerprint` (nothing mapped yet).
  - `--allow-wide-first-run` flag (default False).
  - `main` returns `2` (refusal, with a clear message) when `tier in {internal, all}` AND
    `_is_first_run` AND not the override. `--tier core` and resumed engagements are
    unaffected.

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_orchestrator.py
import json
from pathlib import Path
from amaterasu.agent.orchestrator import _is_first_run, main

def test_is_first_run_true_when_nothing_fingerprinted(tmp_path):
    assert _is_first_run(tmp_path / "missing") is True
    apex = tmp_path / "acme.com"; (apex / "h.acme.com").mkdir(parents=True)
    (apex / "h.acme.com" / "state.json").write_text(json.dumps({"host": "h.acme.com", "fingerprint": {}}))
    assert _is_first_run(apex) is True                      # empty fingerprint = not mapped
    (apex / "h.acme.com" / "state.json").write_text(json.dumps({"host": "h.acme.com", "fingerprint": {"server": {}}}))
    assert _is_first_run(apex) is False                     # has a real fingerprint

def test_main_refuses_wide_tier_on_first_run(tmp_path):
    scope = tmp_path / "scope.txt"; scope.write_text("acme.com\n")
    rc = main(["acme.com", "--scope", str(scope), "--tier", "all", "--mock",
               "--out-dir", str(tmp_path / "t")])
    assert rc == 2                                          # refused before running

def test_main_allows_wide_tier_with_override(tmp_path):
    scope = tmp_path / "scope.txt"; scope.write_text("acme.com\n")
    rc = main(["acme.com", "--scope", str(scope), "--tier", "all", "--mock",
               "--allow-wide-first-run", "--out-dir", str(tmp_path / "t")])
    assert rc == 0                                          # override → proceeds (mock)
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest agent/tests/test_orchestrator.py -k "first_run or wide_tier" -v`
Expected: FAIL — `_is_first_run` / flag / guard missing.

- [ ] **Step 3: Implement**

Add the helper near the other module helpers:

```python
def _is_first_run(apex_dir: Path) -> bool:
    """First run = the engagement has not fingerprinted anything yet. Used to
    fail-closed against an expensive `--tier all` on a fresh wide-scope program."""
    apex_dir = Path(apex_dir)
    if not apex_dir.exists():
        return True
    for child in apex_dir.iterdir():
        sp = child / "state.json"
        if child.is_dir() and sp.exists():
            try:
                if json.loads(sp.read_text(encoding="utf-8")).get("fingerprint"):
                    return False
            except (json.JSONDecodeError, OSError):
                continue
    return True
```

Add the flag in `_build_parser` (next to `--tier`):

```python
    p.add_argument("--allow-wide-first-run", action="store_true",
                   help="permit --tier internal/all on a not-yet-fingerprinted program "
                        "(default: refuse — core first, widen later, to avoid a huge "
                        "first-pass token spend).")
```

In `main`, after `out_base` is computed and before the `run(...)` call, add the guard:

```python
    if args.tier in ("internal", "all") and not args.allow_wide_first_run:
        apex_host = resolve_apex_dir(args.apex, out_base)
        if _is_first_run(out_base / apex_host):
            print(f"orchestrator: refusing --tier {args.tier} on a first run of "
                  f"{args.apex} (nothing fingerprinted yet). Run --tier core first, "
                  f"then widen — or pass --allow-wide-first-run to override.")
            return 2
```

> `resolve_apex_dir` and `TARGETS_DIR`/`out_base` already exist in `main`. Place the guard
> so it runs in both `--mock` and real paths (after `out_base`, before `run`).

- [ ] **Step 4: Run tests**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest agent/tests/test_orchestrator.py -v` then `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest agent/tests -q`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add agent/orchestrator.py agent/tests/test_orchestrator.py
git commit -m "feat(orchestrator): fail-closed first-run guard against --tier all/internal on fresh programs"
```

---

## Self-Review notes (coverage map)

- Spec §1a (status bug) → Task 2. §1b/§1c (id/parent + new event types) → Tasks 1, 3, 4, 5.
- Spec §2 (graph + API) → Tasks 6, 7.
- Spec §3 (node-web UI, layout toggle, side panel, live, filters, UI status) → Tasks 8–11.
- Spec §4 (directive queue, scope-gate, consumption, directive_consumed, Steer UI) → Tasks 12–14.
- Spec §5 (sequencing + testing) → reflected in slice order; tests in every task.
- Risks: wide-scope (filters/layout — Task 10), rationale fallback (Task 4 Step 3), scope-gated directives (Task 13), tool output to evidence not log (Task 3).

**Honest limitation (in scope, documented):** `tool_run` captures the deterministic recon/fingerprint tools that flow through `runner_fn`. The hunt LLM agent's own in-subprocess tool calls are represented on the map by its `reasoning` + `finding` nodes, not individual `tool_run` nodes — capturing those would require transcript parsing and is intentionally out of scope for this plan.
