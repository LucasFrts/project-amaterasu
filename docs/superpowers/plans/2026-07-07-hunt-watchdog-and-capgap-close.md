# Hunt Wall-Clock Watchdog + Cap-Gap Close Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Stop a single hunt from hanging the whole orchestrator indefinitely, and make a `cap_gap` actually closeable by the operator.

**Architecture:** Two independent fixes discovered on the 2026-07-07 stripchat "cobaia" run.
Part A bounds the two blocking calls *inside* the DeepSeek agent loop (the model API
request and the MCP tool JSON-RPC read) so the existing 600 s loop deadline
(`agent_loop.run_loop`, checked only between turns) is actually reachable. Part B makes
the directive drain PROMOTE an already-suspected-but-capped vuln class to the front of
the per-host list, so a directive can pull a `cap_gap` class into the top-N hunt slice
(today it no-ops when the class already exists, which is always true for a cap_gap).

**Tech Stack:** Python 3.10, pytest, the openai SDK (DeepSeek is OpenAI-compatible),
stdio JSON-RPC MCP bridge, `select` for a non-blocking pipe read.

## Global Constraints

- Tests run from INSIDE the repo: `cd amaterasu && python3 -m pytest <path>` (conftest.py
  roots imports; no PYTHONPATH). Runtime `python3 -m amaterasu.…` commands run from the PARENT dir.
- Keep all external deps injectable — `--mock`/FakeProvider and deterministic tests must stay honest.
- New timeout constants go in `agent/config.py` and MUST be strictly less than `HUNT_TIMEOUT = 600`
  so the loop-level deadline stays reachable. Exact values: `DS_API_TIMEOUT = 120`, `MCP_CALL_TIMEOUT = 90`.
- Do not change behavior of the `claude-code` provider path or the `FakeProvider`.
- Part A and Part B are independent; either can ship alone. Commit each task separately.

---

## File Structure

- `agent/config.py` — add `DS_API_TIMEOUT`, `MCP_CALL_TIMEOUT` constants (modify).
- `agent/deepseek/mcp_bridge.py` — `McpStdioSession` gains a per-response read deadline (modify `_rpc`).
- `agent/deepseek/provider.py` — `_build_client` passes a request `timeout` to the OpenAI client (modify).
- `agent/deepseek/tests/test_mcp_bridge.py` — new test: `_rpc` raises on a stalled server (modify).
- `agent/deepseek/tests/test_provider.py` — new test: client built with `timeout` (modify).
- `agent/orchestrator.py` — extract directive-application into a testable helper that PROMOTES
  an existing capped class (modify the inline drain at lines 549-557).
- `agent/tests/test_directives_promote.py` — new unit test for the promote helper (create).

---

# PART A — Hunt wall-clock watchdog

The hang: `agent/deepseek/agent_loop.py:run_loop` checks `time.monotonic() - start > timeout`
only at the TOP of each turn (line 18). Within a turn, `create_fn(messages)` (the DeepSeek
API call) and `executor.execute(...)` → `McpBridge` → `McpStdioSession._rpc` →
`self._proc.stdout.readline()` both block with no timeout. On the stripchat run the MCP read
of `mcp__burp__send_http1_request` never returned; heartbeats kept firing for ~2 h.
`ToolExecutor.execute` already wraps `_execute` in a catch-all that turns any exception into an
`"ERROR: …"` string the model reacts to (`agent/deepseek/tools.py:105-121`) — so making the read
RAISE on deadline needs no orchestrator change; the loop simply continues and the next
top-of-loop deadline check fires.

### Task A1: Bound the MCP JSON-RPC response read

**Files:**
- Modify: `agent/config.py` (add `MCP_CALL_TIMEOUT = 90`)
- Modify: `agent/deepseek/mcp_bridge.py:37-84` (`McpStdioSession.__init__` + `_rpc`)
- Test: `agent/deepseek/tests/test_mcp_bridge.py`

**Interfaces:**
- Consumes: `MCP_CALL_TIMEOUT` from `agent/config.py`.
- Produces: `McpStdioSession(argv, *, timeout: float = MCP_CALL_TIMEOUT)`; `_rpc` raises
  `TimeoutError` if no matching JSON-RPC response arrives within `timeout` seconds.

- [ ] **Step 1: Add the constant.** In `agent/config.py`, directly below `HUNT_TIMEOUT = 600`
  (line 57), add:

```python
DS_API_TIMEOUT = 120           # per DeepSeek API request (s); < HUNT_TIMEOUT so the
MCP_CALL_TIMEOUT = 90          # per MCP tool JSON-RPC read (s); loop deadline stays reachable
```

- [ ] **Step 2: Write the failing test.** Append to `agent/deepseek/tests/test_mcp_bridge.py`:

```python
import os
import time
import pytest
from amaterasu.agent.deepseek.mcp_bridge import McpStdioSession


class _StalledProc:
    """A fake Popen whose stdout never yields a line (blocks like a hung MCP server)."""
    def __init__(self):
        r, w = os.pipe()               # nothing is ever written to w
        self._w = w
        self.stdout = os.fdopen(r, "r")
        self.stdin = open(os.devnull, "w")
    def terminate(self): pass
    def wait(self, timeout=None): pass


def test_rpc_raises_on_stalled_server(monkeypatch):
    # Bypass __init__'s handshake: construct without spawning, inject the stalled proc.
    sess = McpStdioSession.__new__(McpStdioSession)
    sess._proc = _StalledProc()
    sess._id = 0
    sess._timeout = 0.2
    t0 = time.monotonic()
    with pytest.raises(TimeoutError):
        sess._rpc("tools/call", {"name": "x", "arguments": {}})
    assert time.monotonic() - t0 < 2.0     # returned promptly, did not hang
```

- [ ] **Step 3: Run it to confirm it fails.**

Run: `cd amaterasu && python3 -m pytest agent/deepseek/tests/test_mcp_bridge.py::test_rpc_raises_on_stalled_server -v`
Expected: FAIL — `_rpc` blocks (test hangs until pytest's own timeout) or `AttributeError: _timeout`.

- [ ] **Step 4: Implement the deadline.** In `agent/deepseek/mcp_bridge.py`:

Add imports at the top (after the existing `import subprocess`):

```python
import select
from amaterasu.agent.config import MCP_CALL_TIMEOUT
```

Change `__init__` (line 39) to accept and store the timeout, BEFORE the handshake `_rpc` calls:

```python
    def __init__(self, argv: list[str], *, timeout: float = MCP_CALL_TIMEOUT):
        self._proc = subprocess.Popen(argv, stdin=subprocess.PIPE,
                                      stdout=subprocess.PIPE, text=True, bufsize=1)
        self._id = 0
        self._timeout = timeout
        self._rpc("initialize", {"protocolVersion": "2024-11-05",
                                 "capabilities": {}, "clientInfo":
                                 {"name": "amaterasu", "version": "1"}})
        self._notify("notifications/initialized", {})
```

Replace the `_rpc` read loop (lines 53-62) with a `select`-gated, deadline-bounded read:

```python
        deadline = time.monotonic() + self._timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(f"MCP rpc '{method}' timed out after {self._timeout}s")
            ready, _, _ = select.select([self._proc.stdout], [], [], remaining)
            if not ready:
                continue                       # loop re-checks remaining -> raises at deadline
            line = self._proc.stdout.readline()
            if not line:
                return {}
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            if obj.get("id") == self._id:
                return obj.get("result", {})
```

Add `import time` at the top if not already present.

- [ ] **Step 5: Run the test to confirm it passes.**

Run: `cd amaterasu && python3 -m pytest agent/deepseek/tests/test_mcp_bridge.py -v`
Expected: PASS (the new test plus all pre-existing bridge tests).

- [ ] **Step 6: Commit.**

```bash
git add agent/config.py agent/deepseek/mcp_bridge.py agent/deepseek/tests/test_mcp_bridge.py
git commit -m "fix(deepseek): bound MCP JSON-RPC read with MCP_CALL_TIMEOUT

A hung MCP server (e.g. burp send_http1_request) made McpStdioSession._rpc
readline() block forever; run_loop's between-turns deadline never re-checked.
select-gate the read so it raises TimeoutError at the deadline — the executor's
catch-all turns that into an ERROR string and the loop continues."
```

### Task A2: Bound the DeepSeek API request

**Files:**
- Modify: `agent/deepseek/provider.py:23-28` (`_build_client`)
- Test: `agent/deepseek/tests/test_provider.py`

**Interfaces:**
- Consumes: `DS_API_TIMEOUT` from `agent/config.py` (added in Task A1 Step 1).
- Produces: the OpenAI client is constructed with `timeout=DS_API_TIMEOUT`, so a stalled
  `chat.completions.create` raises within that budget (the provider already maps it to
  `LimitHit` → `complete` returns `""`).

- [ ] **Step 1: Write the failing test.** Append to `agent/deepseek/tests/test_provider.py`:

```python
def test_build_client_sets_request_timeout(monkeypatch):
    import amaterasu.agent.deepseek.provider as prov
    from amaterasu.agent.config import DS_API_TIMEOUT
    captured = {}

    class _FakeOpenAI:
        def __init__(self, *a, **kw):
            captured.update(kw)

    import openai
    monkeypatch.setattr(openai, "OpenAI", _FakeOpenAI)
    monkeypatch.setattr(prov, "load_env", lambda: None, raising=False)
    prov._build_client()
    assert captured.get("timeout") == DS_API_TIMEOUT
```

- [ ] **Step 2: Run it to confirm it fails.**

Run: `cd amaterasu && python3 -m pytest agent/deepseek/tests/test_provider.py::test_build_client_sets_request_timeout -v`
Expected: FAIL — `captured.get("timeout")` is `None` (client built without a timeout).

- [ ] **Step 3: Implement.** In `agent/deepseek/provider.py`, change `_build_client` (line 28):

```python
def _build_client():
    from openai import OpenAI

    from amaterasu.agent.config import DS_API_TIMEOUT, load_env
    load_env()                          # pull DEEPSEEK_API_KEY from repo-root .env
    return OpenAI(api_key=os.environ.get("DEEPSEEK_API_KEY"), base_url=_BASE_URL,
                  timeout=DS_API_TIMEOUT)
```

- [ ] **Step 4: Run the test to confirm it passes.**

Run: `cd amaterasu && python3 -m pytest agent/deepseek/tests/test_provider.py -v`
Expected: PASS (new test + all pre-existing provider tests).

- [ ] **Step 5: Commit.**

```bash
git add agent/deepseek/provider.py agent/deepseek/tests/test_provider.py
git commit -m "fix(deepseek): set DS_API_TIMEOUT on the OpenAI client

A stalled chat.completions.create had no request timeout and blocked the agent
loop past HUNT_TIMEOUT. Give the client a per-request deadline; the provider
already maps the resulting error to an empty result so the hunt ends cleanly."
```

### Task A3: Verify the watchdog end-to-end (no hang)

**Files:**
- Test: `agent/deepseek/tests/test_agent_loop.py`

**Interfaces:**
- Consumes: `run_loop` (`agent/deepseek/agent_loop.py`), a fake `create_fn`, a fake executor.

- [ ] **Step 1: Write the test** proving a slow tool call cannot exceed the loop deadline.
  Append to `agent/deepseek/tests/test_agent_loop.py`:

```python
import time
from amaterasu.agent.deepseek.agent_loop import run_loop


class _ToolThenDone:
    """First model turn asks for a tool; the executor is slow; deadline must win."""
    def __init__(self):
        self.n = 0

    def __call__(self, messages):
        self.n += 1
        class _TC:
            id = "1"
            class function:
                name = "shell"
                arguments = "{}"
        class _Msg:
            content = "" if self.n == 1 else "```json\n[]\n```"
            tool_calls = [_TC] if self.n == 1 else None
            usage = None
        return _Msg()


class _SlowExec:
    def execute(self, name, args):
        time.sleep(0.3)                 # slower than the loop timeout below
        return "ok"
    def schemas(self):
        return []


def test_run_loop_stops_at_deadline_despite_slow_tool():
    t0 = time.monotonic()
    out = run_loop(_ToolThenDone(), _SlowExec(), [{"role": "user", "content": "go"}],
                   max_turns=50, timeout=0.1)
    # One tool turn runs (0.3s), then the top-of-loop deadline check breaks the loop.
    assert time.monotonic() - t0 < 2.0
    assert isinstance(out, str)
```

- [ ] **Step 2: Run it.**

Run: `cd amaterasu && python3 -m pytest agent/deepseek/tests/test_agent_loop.py::test_run_loop_stops_at_deadline_despite_slow_tool -v`
Expected: PASS with the CURRENT `run_loop` (the top-of-loop check already breaks once
`execute` returns; A1/A2 are what guarantee `execute`/`create_fn` themselves return). This
test is a regression guard — no production change needed.

- [ ] **Step 3: Commit.**

```bash
git add agent/deepseek/tests/test_agent_loop.py
git commit -m "test(deepseek): guard that a slow tool call can't outlive the loop deadline"
```

---

# PART B — Make cap_gap classes closeable via directives

The bug: the hunt caps each host at `SPECIALIZED_PER_HOST = 3` suspected classes
(`agent/orchestrator.py:582-583`, slice applied BEFORE the budget check). Classes past slot 3
become `cap_gaps` and are never hunted. Neither operator lever closes them: `--max-hunts` is a
global budget that never reaches the sliced-off classes, and the directive drain
(`orchestrator.py:549-557`) only INSERTS a class `if not any(s['vuln_class']==vc ...)` — but a
cap_gap class is already in `suspected` by definition, so the insert no-ops and the class stays
capped. Fix: the drain PROMOTES an existing class to the front (so it enters the top-3 slice)
instead of no-op'ing.

### Task B1: Directive drain promotes an existing capped class

**Files:**
- Modify: `agent/orchestrator.py:549-557` (extract the per-directive mutation into a helper and
  make it promote)
- Test: `agent/tests/test_directives_promote.py` (create)

**Interfaces:**
- Produces: `apply_directive_to_suspected(suspected: list[dict], vuln_class: str, hint) -> list[dict]`
  — returns a new list where `vuln_class` is at index 0 with `confidence: 1.0, source: "directive"`,
  moving it if already present (dedup by `vuln_class`) or inserting it if new. Pure function, no I/O.

- [ ] **Step 1: Write the failing test.** Create `agent/tests/test_directives_promote.py`:

```python
from amaterasu.agent.orchestrator import apply_directive_to_suspected


def test_promotes_existing_capped_class_to_front():
    suspected = [
        {"vuln_class": "info-disclosure", "confidence": 0.85},
        {"vuln_class": "actuator-exposure", "confidence": 0.75},
        {"vuln_class": "wordpress", "confidence": 0.55},
        {"vuln_class": "idor", "confidence": 0.4},          # capped (index 3, past top-3)
    ]
    out = apply_directive_to_suspected(suspected, "idor", "check REST user IDs")
    assert out[0]["vuln_class"] == "idor"
    assert out[0]["confidence"] == 1.0
    assert out[0]["source"] == "directive"
    # idor appears exactly once (promoted, not duplicated)
    assert [s["vuln_class"] for s in out].count("idor") == 1
    assert len(out) == len(suspected)


def test_inserts_new_class_at_front():
    suspected = [{"vuln_class": "xss", "confidence": 0.5}]
    out = apply_directive_to_suspected(suspected, "ssti", None)
    assert out[0]["vuln_class"] == "ssti"
    assert out[0]["confidence"] == 1.0
    assert [s["vuln_class"] for s in out] == ["ssti", "xss"]
```

- [ ] **Step 2: Run it to confirm it fails.**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_directives_promote.py -v`
Expected: FAIL — `ImportError: cannot import name 'apply_directive_to_suspected'`.

- [ ] **Step 3: Add the helper.** In `agent/orchestrator.py`, add near the other module-level
  helpers (e.g. just above `_read_scope`, around line 1143):

```python
def apply_directive_to_suspected(suspected, vuln_class, hint):
    """Return a new suspected list with `vuln_class` promoted to the front at
    confidence 1.0. If the class is already present (e.g. a cap_gap class past the
    per-host slice) it is MOVED to the front rather than duplicated; if new it is
    inserted. This is what lets a directive pull a capped class into the top-N
    hunt slice."""
    rest = [s for s in (suspected or []) if s.get("vuln_class") != vuln_class]
    return [{"vuln_class": vuln_class, "confidence": 1.0,
             "source": "directive", "hint": hint}] + rest
```

- [ ] **Step 4: Rewire the drain to use it.** In `agent/orchestrator.py`, replace the inline
  mutation (lines 552-557) inside the directive-drain block:

```python
            sd = apex.subdomain(host)
            suspected = sd.state.get("suspected", [])
            vc = d.get("vuln_class")
            if vc:
                sd.set_suspected(apply_directive_to_suspected(suspected, vc, d.get("hint")))
```

- [ ] **Step 5: Run the unit test to confirm it passes.**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_directives_promote.py -v`
Expected: PASS (both cases).

- [ ] **Step 6: Run the existing directives + orchestrator tests for regressions.**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_directives.py agent/tests/test_dispatch.py -v`
Expected: PASS (no regressions in the drain/dispatch path).

- [ ] **Step 7: Commit.**

```bash
git add agent/orchestrator.py agent/tests/test_directives_promote.py
git commit -m "fix(orchestrator): directive drain promotes an existing capped class

A cap_gap class is already in suspected, so the old insert-if-absent drain
no-op'd and the class stayed past the SPECIALIZED_PER_HOST slice — directives
could not close a cap_gap. Promote (move-to-front at confidence 1.0) instead,
so a directive pulls the capped class into the top-N hunt slice."
```

### Task B2: Document the real cap-gap-close path in the hunt skill

**Files:**
- Modify: `commands/amaterasu-hunt.md` (the `/amaterasu-hunt` Step 3 cap_gaps guidance) — verify
  exact path with `git grep -l "cap_gaps"` under `commands/` and `plugin/` before editing.

**Interfaces:** none (docs only).

- [ ] **Step 1: Locate the skill text.**

Run: `cd amaterasu && git grep -ln "cap_gaps" commands plugin skills`
Expected: the file containing the Step-3 "close the gap now (a targeted re-run…)" wording.

- [ ] **Step 2: Replace the vague "targeted re-run" wording** with the concrete directive path,
  e.g.:

```markdown
2. **`cap_gaps` is non-empty** — each entry is `{"host", "missed"}`: a suspected
   vuln class that lost the per-host `SPECIALIZED_PER_HOST` slice. To hunt one,
   enqueue a directive for it (it is promoted into the top-N slice), then re-run
   `--phases hunt,validate,report`:

       python3 -c "from pathlib import Path; from amaterasu.agent import directives as D; \
         D.append_directive(Path('targets/<apex>'), {'seed_host':'<host>','vuln_class':'<class>'})"

   `--max-hunts` alone does NOT close a cap_gap (the class is sliced off before the
   budget check).
```

- [ ] **Step 3: Commit.**

```bash
git add commands/amaterasu-hunt.md
git commit -m "docs(hunt): cap_gaps close via a promoted directive, not --max-hunts"
```

---

## Self-Review

**Spec coverage:**
- Watchdog / hang (finding #4): Task A1 bounds the MCP read, A2 bounds the API request, A3 guards
  the loop deadline — the two unbounded inner calls that caused the 2 h hang are both covered.
- Cap-gap not closeable (findings #2/#3): Task B1 makes the directive drain promote a capped class;
  B2 corrects the skill guidance so the operator uses the working lever.

**Placeholder scan:** none — every code step shows the exact code; every run step shows the exact
command and expected result. B2 Step 1 uses a `git grep` to confirm the doc path rather than
guessing it.

**Type consistency:** `MCP_CALL_TIMEOUT`/`DS_API_TIMEOUT` are defined in A1 Step 1 and consumed in
A1/A2. `apply_directive_to_suspected(suspected, vuln_class, hint)` is defined in B1 Step 3 and
consumed by the drain in B1 Step 4 and the tests in B1 Step 1 with matching arity and the
`{"vuln_class","confidence","source","hint"}` shape used elsewhere in the drain.

**Note on the two subsystems:** Part A (deepseek provider) and Part B (orchestrator) are
independent and share no code — they could be two separate plans, but both are small and land
from the same cobaia run, so they are kept in one document with clearly separated, independently
committable tasks.
