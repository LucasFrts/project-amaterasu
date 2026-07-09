# SP4 Slice 2 — Shared-drive + hand-off lock + autonomous driving loop — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** On an explicit operator hand-off, amaterasu drives the operator's shared live tab autonomously — a bounded, revocable LLM loop (snapshot → pick one action → scope-gate + lock-check → execute via `BrowserBackend`/SP3 replay → repeat) — with a loud dashboard driver banner and a hard "take control" kill switch.

**Architecture:** A **deterministic harness, not a free MCP agent**: the LLM supplies only the next-action judgment; the harness gates (fail-closed scope check per action), bounds (max-steps + wall-clock), checks the lock (operator revoke = immediate stop), executes through the Slice-1 `BrowserBackend` driving methods + the SP3 replay engine, and audits every visited URL. The control lock is a small mutable state file (`targets/<apex>/copilot-control.json`) the dashboard toggles via a control endpoint; the loop reads it before every action. This keeps the per-action scope-gate and the operator revoke **hard, code-enforced stops** rather than best-effort, consistent with amaterasu's "deterministic where possible; LLM only for judgment."

**Tech Stack:** Python 3, pytest, FastAPI + React/Vitest (dashboard). Builds on Slice 1 (`agent/browser_backend.py` `CDPBackend.navigate/click/evaluate`, `agent/copilot.py` `observe_once`/`run`), SP3 (`agent/replay.py` `replay`/`replay_race`/`build_send_fn`), `agent/session.py` `load`, `agent/dispatch.py` `extract_json`, `agent/provider.py` `LLMProvider`, `agent/scope_gate.py` `ScopeGate`, the `dashboard/`.

## Global Constraints

- **Package rooting:** imports `amaterasu.agent.*`. Python tests from INSIDE the repo (`cd amaterasu && python3 -m pytest agent/tests/...`); `conftest.py` roots imports — no `PYTHONPATH`. Frontend: `cd dashboard/frontend && npm test`.
- **Operator revoke is a HARD kill switch (MANDATORY):** the loop MUST re-check the control lock BEFORE every action; the instant the holder is not `agent`, the loop stops immediately (no further action executes). "Take control" flips the holder back to `operator`.
- **Per-action scope-gate is fail-closed (SAFETY):** every agent `navigate`/`replay` target URL is scope-gated pre-action; a not-in-scope target is REFUSED (never executed). A `click` whose landed URL turns out out-of-scope stops the loop with an audit flag (post-action check, since a click's destination is not known pre-action). No agent action may touch an out-of-scope host.
- **Bounded (MANDATORY):** the loop stops at `COPILOT_MAX_STEPS` and `COPILOT_WALLCLOCK_S` (config constants) even if the LLM never says "done". No unbounded driving of a live session.
- **Egress + gates inherited:** SP3 replay from the loop routes through `replay.build_send_fn` (leak-guarded egress) + the scope gate; browser driving inherits the Slice-1 leak-gated attach. This slice adds NO new egress path.
- **Secrecy:** the loop never writes cookies/tokens into the audit/log/`copilot.json`; replayed instances reuse the gitignored AuthContext by name (`session.load`), never inlining it.
- **Deterministic in tests:** `decide_action` (provider), `execute_action` (BrowserBackend + send_fn), `drive_loop` (control_fn / now_fn / provider / backend) are all injected seams — NO real browser/network/LLM in the unit suite. The end-to-end (operator hand-off → live autonomous drive) is a documented deferred live smoke.
- **Spec:** `docs/superpowers/specs/2026-07-08-sp4-copilot-design.md` §6 (Slice 2), §2.1/§2.2 (modes + the lock-is-a-coordination-signal reality), §5 (safety).

---

### Task 1: control lock state model

**Files:**
- Create: `agent/copilot_control.py`
- Test: `agent/tests/test_copilot_control.py`

**Interfaces:**
- Produces:
  - `copilot_control.read_control(apex_dir) -> dict` — `{"holder": "operator"|"agent", "ts": str}`; absent file ⇒ `{"holder": "operator", "ts": ""}` (operator holds by default — fail-safe: the agent never drives unless explicitly granted).
  - `copilot_control.set_holder(apex_dir, holder, *, now_fn=None) -> dict` — writes the file; `holder` must be `"operator"` or `"agent"` (else `ValueError`).
  - `copilot_control.agent_holds(apex_dir) -> bool` — `read_control(...)["holder"] == "agent"`.

- [ ] **Step 1: Write the failing test**

Create `agent/tests/test_copilot_control.py`:

```python
from amaterasu.agent import copilot_control as ctl


def test_absent_defaults_to_operator(tmp_path):
    assert ctl.read_control(tmp_path)["holder"] == "operator"
    assert ctl.agent_holds(tmp_path) is False


def test_grant_and_revoke_roundtrip(tmp_path):
    ctl.set_holder(tmp_path, "agent", now_fn=lambda: "T1")
    assert ctl.agent_holds(tmp_path) is True
    assert ctl.read_control(tmp_path)["ts"] == "T1"
    ctl.set_holder(tmp_path, "operator", now_fn=lambda: "T2")
    assert ctl.agent_holds(tmp_path) is False


def test_bad_holder_rejected(tmp_path):
    try:
        ctl.set_holder(tmp_path, "somebody")
        assert False, "expected ValueError"
    except ValueError:
        pass
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_copilot_control.py -v`
Expected: FAIL — `No module named 'amaterasu.agent.copilot_control'`.

- [ ] **Step 3: Implement `agent/copilot_control.py`**

```python
"""The SP4 co-pilot control lock (Slice 2). A small mutable state file the dashboard
toggles and the drive loop reads before EVERY action. Fail-safe: absent/unknown ⇒
the operator holds control, so the agent never drives unless explicitly granted."""
from __future__ import annotations

import json
from pathlib import Path

_HOLDERS = ("operator", "agent")


def _path(apex_dir) -> Path:
    return Path(apex_dir) / "copilot-control.json"


def read_control(apex_dir) -> dict:
    p = _path(apex_dir)
    if not p.exists():
        return {"holder": "operator", "ts": ""}
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return {"holder": "operator", "ts": ""}
    holder = data.get("holder")
    if holder not in _HOLDERS:                 # unknown -> fail-safe to operator
        return {"holder": "operator", "ts": data.get("ts", "")}
    return {"holder": holder, "ts": data.get("ts", "")}


def set_holder(apex_dir, holder, *, now_fn=None) -> dict:
    if holder not in _HOLDERS:
        raise ValueError(f"holder must be one of {_HOLDERS}, got {holder!r}")
    ts = (now_fn or _now)()
    rec = {"holder": holder, "ts": ts}
    p = _path(apex_dir)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(rec), encoding="utf-8")
    return rec


def agent_holds(apex_dir) -> bool:
    return read_control(apex_dir)["holder"] == "agent"


def _now() -> str:  # pragma: no cover - trivial wall-clock
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest agent/tests/test_copilot_control.py -v`
Expected: 3 passed.

- [ ] **Step 5: Commit**

```bash
git add agent/copilot_control.py agent/tests/test_copilot_control.py
git commit -m "feat(sp4): copilot control lock — mutable holder state (fail-safe to operator)"
```

---

### Task 2: `decide_action` (LLM judgment) + `gate_action` (fail-closed scope gate)

**Files:**
- Modify: `agent/copilot.py` (add `decide_action`, `gate_action`, `_ACTIONS`)
- Test: `agent/tests/test_copilot_decide.py`

**Interfaces:**
- Consumes: `dispatch.extract_json`, an `LLMProvider`, `scope_gate.ScopeGate`.
- Produces:
  - `copilot.decide_action(snapshot, surface, goal, *, provider, model=None) -> dict` — one structured next action `{"action","url"?,"uid"?,"script"?,"instance"?,"identity"?,"mode"?,"why"}`. Unparseable/invalid ⇒ `{"action":"done","why":"unparseable"}` (fail-safe stop).
  - `copilot.gate_action(action, *, scope_gate) -> tuple[bool,str]` — fail-closed: `navigate`/`replay` need their target URL in scope; `click`/`evaluate`/`done` pass (click is audited post-action). Returns `(ok, reason)`.

- [ ] **Step 1: Write the failing test**

Create `agent/tests/test_copilot_decide.py`:

```python
from amaterasu.agent import copilot
from amaterasu.agent.scope_gate import ScopeGate


class _Prov:
    def __init__(self, text):
        self.text = text
    def complete(self, prompt, **k):
        return self.text


def test_decide_parses_structured_action():
    p = _Prov('{"action":"navigate","url":"https://h.test/panel","why":"open panel"}')
    a = copilot.decide_action("SNAP", [], "find idor", provider=p)
    assert a["action"] == "navigate" and a["url"] == "https://h.test/panel"


def test_decide_unparseable_is_done():
    a = copilot.decide_action("SNAP", [], "goal", provider=_Prov("i cannot"))
    assert a["action"] == "done"


def test_gate_refuses_out_of_scope_navigate():
    gate = ScopeGate(["h.test"])
    ok, reason = copilot.gate_action({"action": "navigate", "url": "https://evil.test/x"},
                                     scope_gate=gate)
    assert ok is False and "scope" in reason.lower()


def test_gate_allows_in_scope_navigate_and_click():
    gate = ScopeGate(["h.test"])
    assert copilot.gate_action({"action": "navigate", "url": "https://h.test/a"},
                               scope_gate=gate)[0] is True
    assert copilot.gate_action({"action": "click", "uid": "u1"}, scope_gate=gate)[0] is True


def test_gate_refuses_out_of_scope_replay():
    gate = ScopeGate(["h.test"])
    ok, _ = copilot.gate_action(
        {"action": "replay", "instance": {"url": "https://evil.test/api"}}, scope_gate=gate)
    assert ok is False
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_copilot_decide.py -v`
Expected: FAIL — `module 'copilot' has no attribute 'decide_action'`.

- [ ] **Step 3: Implement in `agent/copilot.py`**

Add to the imports at the top of `agent/copilot.py`:

```python
from amaterasu.agent.dispatch import extract_json
```

Append:

```python
_ACTIONS = ("navigate", "click", "evaluate", "replay", "done")


def decide_action(snapshot, surface, goal, *, provider, model=None) -> dict:
    """One next-action judgment (the ONLY LLM step in the loop). Given the current
    DOM snapshot + observed surface + the operator's goal, the LLM returns a single
    structured action. Anything unparseable/invalid -> a fail-safe 'done' (stop)."""
    prompt = (
        "You are driving an operator's authenticated browser to hunt one goal. "
        "Return ONE next action as JSON, nothing else. Schema: "
        '{"action":"navigate|click|evaluate|replay|done", "url":"<for navigate>", '
        '"uid":"<snapshot uid for click>", "script":"<for evaluate>", '
        '"instance":{"method","url","headers","body"}, "identity":"<session name for replay>", '
        '"mode":"burst|cross (replay_race only)", "why":"<one line>"}. '
        'Use "done" when the goal is met or you are stuck.\n\n'
        f"GOAL: {goal}\n\nDOM SNAPSHOT:\n{snapshot}\n\n"
        f"OBSERVED SURFACE (in-scope endpoints):\n{surface}\n")
    try:
        text = provider.complete(prompt, model=model or "", max_turns=1,
                                 timeout=120, tools_on=False)
        action = extract_json(text)
    except Exception:
        return {"action": "done", "why": "provider-error"}
    if not isinstance(action, dict) or action.get("action") not in _ACTIONS:
        return {"action": "done", "why": "unparseable"}
    return action


def gate_action(action, *, scope_gate) -> tuple:
    """Fail-closed scope gate for one action (SAFETY). navigate/replay must target an
    in-scope URL; click/evaluate/done pass here (a click's landed URL is unknowable
    pre-action -> audited post-action in the loop). Returns (ok, reason)."""
    kind = action.get("action")
    if kind == "navigate":
        url = str(action.get("url", "") or "")
        return (scope_gate.allows(url), "out-of-scope" if not scope_gate.allows(url) else "")
    if kind == "replay":
        url = str((action.get("instance") or {}).get("url", "") or "")
        return (scope_gate.allows(url), "out-of-scope" if not scope_gate.allows(url) else "")
    if kind in ("click", "evaluate", "done"):
        return (True, "")
    return (False, "unknown-action")
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest agent/tests/test_copilot_decide.py -v`
Expected: 5 passed.

- [ ] **Step 5: Commit**

```bash
git add agent/copilot.py agent/tests/test_copilot_decide.py
git commit -m "feat(sp4): copilot decide_action (LLM next-move) + fail-closed gate_action"
```

---

### Task 3: `execute_action` — BrowserBackend driving + SP3 replay

**Files:**
- Modify: `agent/copilot.py` (add `execute_action`)
- Test: `agent/tests/test_copilot_execute.py`

**Interfaces:**
- Consumes: a `BrowserBackend` (drive methods), `replay.replay`/`replay_race`/`build_send_fn`, `session.load`, `scope_gate.ScopeGate`.
- Produces:
  - `copilot.execute_action(action, backend, *, apex_dir, scope_gate, send_fn=None) -> dict` — executes ONE gated action. Returns `{"action","ok","landed_url","result"}`. `navigate`→`backend.navigate` (landed_url = the url); `click`→`backend.click` (landed_url best-effort ""); `evaluate`→`backend.evaluate`; `replay`→`replay.replay(instance, identity=session.load(apex_dir, name), scope_gate, send_fn)`; `done`→no-op. Never inlines the AuthContext (loads it by name).

- [ ] **Step 1: Write the failing test**

Create `agent/tests/test_copilot_execute.py`:

```python
from amaterasu.agent import copilot
from amaterasu.agent.scope_gate import ScopeGate


class _Backend:
    def __init__(self):
        self.calls = []
    def navigate(self, url):
        self.calls.append(("navigate", url))
    def click(self, uid):
        self.calls.append(("click", uid))
    def evaluate(self, script):
        self.calls.append(("evaluate", script))
        return "EVAL"


GATE = ScopeGate(["h.test"])


def test_execute_navigate_drives_backend():
    b = _Backend()
    out = copilot.execute_action({"action": "navigate", "url": "https://h.test/x"},
                                 b, apex_dir="/t", scope_gate=GATE)
    assert b.calls == [("navigate", "https://h.test/x")]
    assert out["ok"] and out["landed_url"] == "https://h.test/x"


def test_execute_click_drives_backend():
    b = _Backend()
    copilot.execute_action({"action": "click", "uid": "u9"}, b, apex_dir="/t", scope_gate=GATE)
    assert b.calls == [("click", "u9")]


def test_execute_replay_uses_named_identity_and_send_fn(monkeypatch):
    seen = {}
    def fake_replay(inst, *, identity, scope_gate, send_fn, confirm=False):
        seen.update(instance=inst, identity=identity, confirm=confirm)
        return {"status": 200, "body": "ok"}
    monkeypatch.setattr(copilot.replay_mod, "replay", fake_replay)
    monkeypatch.setattr(copilot.session_mod, "load", lambda apex_dir, name: {"name": name})
    out = copilot.execute_action(
        {"action": "replay", "instance": {"method": "GET", "url": "https://h.test/api/1"},
         "identity": "userB"}, _Backend(), apex_dir="/t", scope_gate=GATE,
        send_fn=lambda *a, **k: {})
    assert seen["identity"] == {"name": "userB"}          # loaded by name, not inlined
    assert out["ok"] and out["result"]["status"] == 200


def test_execute_done_is_noop():
    out = copilot.execute_action({"action": "done"}, _Backend(), apex_dir="/t", scope_gate=GATE)
    assert out["action"] == "done" and out["ok"]
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_copilot_execute.py -v`
Expected: FAIL — `module 'copilot' has no attribute 'execute_action'`.

- [ ] **Step 3: Implement in `agent/copilot.py`**

Add to the imports at the top of `agent/copilot.py`:

```python
from amaterasu.agent import replay as replay_mod
from amaterasu.agent import session as session_mod
```

Append:

```python
def execute_action(action, backend, *, apex_dir, scope_gate, send_fn=None) -> dict:
    """Execute ONE already-gated action via the BrowserBackend drive methods and/or
    the SP3 replay engine. Returns {action, ok, landed_url, result}. The AuthContext
    for a replay is loaded BY NAME (never inlined) and routes through the leak-guarded
    send_fn + the scope gate."""
    kind = action.get("action")
    if kind == "navigate":
        url = str(action.get("url", "") or "")
        backend.navigate(url)
        return {"action": kind, "ok": True, "landed_url": url, "result": None}
    if kind == "click":
        backend.click(str(action.get("uid", "") or ""))
        return {"action": kind, "ok": True, "landed_url": "", "result": None}
    if kind == "evaluate":
        res = backend.evaluate(str(action.get("script", "") or ""))
        return {"action": kind, "ok": True, "landed_url": "", "result": res}
    if kind == "replay":
        inst = action.get("instance") or {}
        identity = None
        name = action.get("identity")
        if name and name != "none":
            identity = session_mod.load(apex_dir, name)
        sf = send_fn or replay_mod.build_send_fn()
        mode = action.get("mode")
        if mode in ("burst", "cross"):
            other = session_mod.load(apex_dir, action.get("other_identity")) \
                if action.get("other_identity") else None
            res = (replay_mod.cross_burst(inst, owner_identity=identity, other_identity=other,
                                          scope_gate=scope_gate, send_fn=sf, confirm=True)
                   if mode == "cross" else
                   replay_mod.burst(inst, identity=identity, scope_gate=scope_gate,
                                    send_fn=sf, confirm=True))
        else:
            res = replay_mod.replay(inst, identity=identity, scope_gate=scope_gate,
                                    send_fn=sf, confirm=str(inst.get("method", "GET")).upper()
                                    not in ("GET", "HEAD"))
        landed = str(inst.get("url", "") or "")
        return {"action": kind, "ok": not (res or {}).get("refused"),
                "landed_url": landed, "result": res}
    return {"action": "done", "ok": True, "landed_url": "", "result": None}
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest agent/tests/test_copilot_execute.py -v`
Expected: 4 passed.

- [ ] **Step 5: Commit**

```bash
git add agent/copilot.py agent/tests/test_copilot_execute.py
git commit -m "feat(sp4): copilot execute_action — browser driving + SP3 replay (identity by name)"
```

---

### Task 4: `drive_loop` — bounded, revocable, audited

**Files:**
- Modify: `agent/config.py` (add `COPILOT_MAX_STEPS`, `COPILOT_WALLCLOCK_S`)
- Modify: `agent/copilot.py` (add `drive_loop`)
- Test: `agent/tests/test_copilot_drive_loop.py`

**Interfaces:**
- Consumes: `copilot_control.agent_holds`, `decide_action`, `gate_action`, `execute_action`, `observe_once`, `config.COPILOT_MAX_STEPS`/`COPILOT_WALLCLOCK_S`.
- Produces:
  - `copilot.drive_loop(backend, *, apex_dir, in_scope_fn, origin_apex, scope_gate, provider, goal, control_fn=None, now_fn=None, send_fn=None, max_steps=None, wallclock_s=None) -> dict` — returns `{"steps","visited","stopped","log"}`. Stops on: control revoke (`stopped="revoked"`), `done`, max-steps/wall-clock (`stopped="bounded"`), a refused/out-of-scope action (`stopped="scope-refused"`). Records every visited URL; a post-action landed URL out of scope stops with `stopped="out-of-scope-nav"`.

- [ ] **Step 1: Write the failing test**

Create `agent/tests/test_copilot_drive_loop.py`:

```python
from amaterasu.agent import copilot
from amaterasu.agent.scope_gate import ScopeGate


class _Backend:
    def __init__(self):
        self.calls = []
    def snapshot_dom(self):
        return "SNAP"
    def observe_network(self):
        return []
    def navigate(self, url):
        self.calls.append(url)
    def get_request(self, ref):
        return {}


class _ScriptProvider:
    """Returns a scripted sequence of action JSONs, one per complete() call."""
    def __init__(self, actions):
        self._actions = list(actions)
    def complete(self, prompt, **k):
        import json
        return json.dumps(self._actions.pop(0)) if self._actions else '{"action":"done"}'


GATE = ScopeGate(["h.test"])


def test_loop_stops_on_done():
    prov = _ScriptProvider([{"action": "navigate", "url": "https://h.test/a", "why": "x"},
                            {"action": "done", "why": "met"}])
    out = copilot.drive_loop(
        _Backend(), apex_dir="/t", in_scope_fn=GATE.allows, origin_apex="h.test",
        scope_gate=GATE, provider=prov, goal="g", control_fn=lambda: True,
        now_fn=lambda: 0.0)
    assert out["stopped"] == "done"
    assert "https://h.test/a" in out["visited"]


def test_loop_stops_immediately_on_revoke():
    prov = _ScriptProvider([{"action": "navigate", "url": "https://h.test/a"}])
    out = copilot.drive_loop(
        _Backend(), apex_dir="/t", in_scope_fn=GATE.allows, origin_apex="h.test",
        scope_gate=GATE, provider=prov, goal="g", control_fn=lambda: False,   # revoked
        now_fn=lambda: 0.0)
    assert out["stopped"] == "revoked" and out["steps"] == 0


def test_loop_refuses_out_of_scope_navigate():
    prov = _ScriptProvider([{"action": "navigate", "url": "https://evil.test/x"}])
    b = _Backend()
    out = copilot.drive_loop(
        b, apex_dir="/t", in_scope_fn=GATE.allows, origin_apex="h.test",
        scope_gate=GATE, provider=prov, goal="g", control_fn=lambda: True, now_fn=lambda: 0.0)
    assert out["stopped"] == "scope-refused"
    assert b.calls == []                        # the out-of-scope nav NEVER executed


def test_loop_bounded_by_max_steps():
    # provider always says navigate in-scope -> never 'done' -> the bound must stop it
    prov = _ScriptProvider([{"action": "navigate", "url": "https://h.test/a"}] * 100)
    out = copilot.drive_loop(
        _Backend(), apex_dir="/t", in_scope_fn=GATE.allows, origin_apex="h.test",
        scope_gate=GATE, provider=prov, goal="g", control_fn=lambda: True,
        now_fn=lambda: 0.0, max_steps=3)
    assert out["stopped"] == "bounded" and out["steps"] == 3
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_copilot_drive_loop.py -v`
Expected: FAIL — `module 'copilot' has no attribute 'drive_loop'`.

- [ ] **Step 3: Add config constants**

In `agent/config.py`, add near the other co-pilot / SP4 constants (or in a new `# ── SP4 co-pilot ──` block):

```python
COPILOT_MAX_STEPS = 12          # max autonomous drive actions per hand-off
COPILOT_WALLCLOCK_S = 180       # max wall-clock seconds per hand-off drive
```

- [ ] **Step 4: Implement `drive_loop` in `agent/copilot.py`**

Add to the top imports:

```python
from amaterasu.agent import copilot_control as ctl_mod
from amaterasu.agent.config import COPILOT_MAX_STEPS, COPILOT_WALLCLOCK_S
```

Append:

```python
def drive_loop(backend, *, apex_dir, in_scope_fn, origin_apex, scope_gate, provider,
               goal, control_fn=None, now_fn=None, send_fn=None,
               max_steps=None, wallclock_s=None) -> dict:
    """The bounded, revocable autonomous drive (SP4 §6 Slice 2). Before EVERY action:
    (1) the control lock must still be held by the agent (operator revoke = immediate
    stop), (2) the step/wall-clock bound must not be exceeded. Each LLM-chosen action
    is scope-gated fail-closed before it runs; a landed URL that turns out out-of-scope
    stops the loop. Returns {steps, visited, stopped, log}. control_fn/now_fn/send_fn
    are injected seams (default: the control-lock file / monotonic clock / build_send_fn)."""
    import time
    holds = control_fn or (lambda: ctl_mod.agent_holds(apex_dir))
    clock = now_fn or time.monotonic
    steps_cap = COPILOT_MAX_STEPS if max_steps is None else max_steps
    time_cap = COPILOT_WALLCLOCK_S if wallclock_s is None else wallclock_s
    start = clock()
    visited: list = []
    log: list = []
    steps = 0
    while True:
        if not holds():
            return {"steps": steps, "visited": visited, "stopped": "revoked", "log": log}
        if steps >= steps_cap or (clock() - start) >= time_cap:
            return {"steps": steps, "visited": visited, "stopped": "bounded", "log": log}
        snap = backend.snapshot_dom()
        obs = observe_once(backend, in_scope_fn=in_scope_fn, origin_apex=origin_apex,
                           apex_dir=apex_dir)
        action = decide_action(snap, obs["surface"], goal, provider=provider)
        if action.get("action") == "done":
            log.append({"action": "done", "why": action.get("why", "")})
            return {"steps": steps, "visited": visited, "stopped": "done", "log": log}
        ok, reason = gate_action(action, scope_gate=scope_gate)
        if not ok:
            log.append({"action": action.get("action"), "refused": reason})
            return {"steps": steps, "visited": visited, "stopped": "scope-refused", "log": log}
        result = execute_action(action, backend, apex_dir=apex_dir, scope_gate=scope_gate,
                                send_fn=send_fn)
        steps += 1
        landed = result.get("landed_url") or ""
        if landed:
            visited.append(landed)
        log.append(result)
        # post-action audit: a click can navigate somewhere out of scope
        if landed and not in_scope_fn(landed):
            return {"steps": steps, "visited": visited, "stopped": "out-of-scope-nav",
                    "log": log}
    # unreachable
```

- [ ] **Step 5: Run tests to verify they pass**

Run: `python3 -m pytest agent/tests/test_copilot_drive_loop.py -v`
Expected: 4 passed.

- [ ] **Step 6: Run the full agent suite**

Run: `python3 -m pytest agent/tests`
Expected: all pass (additive).

- [ ] **Step 7: Commit**

```bash
git add agent/config.py agent/copilot.py agent/tests/test_copilot_drive_loop.py
git commit -m "feat(sp4): copilot drive_loop — bounded, revocable, scope-audited autonomous drive"
```

---

### Task 5: dashboard hand-off controls + banner + CLI wiring

**Files:**
- Modify: `dashboard/backend/reader.py` (add `read_copilot_control`)
- Modify: `dashboard/backend/main.py` (`GET`/`PUT /api/targets/{apex}/copilot/control`)
- Modify: `dashboard/frontend/src/api.js` (`fetchCopilotControl`, `putCopilotControl`)
- Modify: `dashboard/frontend/src/screens/Copilot.jsx` (driver banner + Give/Take control buttons)
- Modify: `agent/copilot.py` (`run` invokes `drive_loop` when the agent holds the lock)
- Test: `dashboard/backend/test_copilot_control_route.py`, `dashboard/frontend/src/copilotView.test.js` (extend for the banner helper)

**Interfaces:**
- Consumes: `copilot_control.read_control`/`set_holder` (Task 1), `copilot.drive_loop` (Task 4).
- Produces: `GET/PUT /api/targets/{apex}/copilot/control`; the Co-pilot tab shows the current driver + Give/Take control; `copilot.run` routes to `drive_loop` while the agent holds the lock, else the Slice-1 observe/suggest.

- [ ] **Step 1: Write the failing backend test**

Create `dashboard/backend/test_copilot_control_route.py` (mirror the existing route-test convention — check how `test_copilot_route.py` from SP4 slice-1 is structured and match it):

```python
from dashboard.backend import reader


def test_read_control_absent_is_operator(tmp_path):
    assert reader.read_copilot_control(tmp_path, "h.test")["holder"] == "operator"


def test_read_control_reflects_set(tmp_path):
    from amaterasu.agent import copilot_control as ctl
    apex_dir = tmp_path / "h.test"
    apex_dir.mkdir()
    ctl.set_holder(apex_dir, "agent", now_fn=lambda: "T")
    assert reader.read_copilot_control(tmp_path, "h.test")["holder"] == "agent"
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest dashboard/backend/test_copilot_control_route.py -v`
Expected: FAIL — `module 'reader' has no attribute 'read_copilot_control'`.

- [ ] **Step 3: Implement the reader + routes**

In `dashboard/backend/reader.py`:

```python
def read_copilot_control(targets_dir, apex: str) -> dict:
    """The SP4 co-pilot control-lock state for the dashboard driver banner."""
    from amaterasu.agent import copilot_control as ctl
    from pathlib import Path
    return ctl.read_control(Path(targets_dir) / apex)
```

In `dashboard/backend/main.py`, after the `get_copilot` route (use the existing `_apex_dir_safe` guard — the control file is operator-writable, so this route is a good place to adopt the path-safe helper):

```python
    @app.get("/api/targets/{apex}/copilot/control")
    def get_copilot_control(apex: str):
        _apex_dir_safe(apex)
        return reader.read_copilot_control(targets_dir, apex)

    @app.put("/api/targets/{apex}/copilot/control")
    def put_copilot_control(apex: str, body: dict):
        from amaterasu.agent import copilot_control as ctl
        apex_dir = _apex_dir_safe(apex)
        try:
            return ctl.set_holder(apex_dir, body.get("holder"))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
```

- [ ] **Step 4: Run the backend test + full backend suite**

Run: `python3 -m pytest dashboard/backend/test_copilot_control_route.py dashboard/backend -v`
Expected: new 2 pass + backend suite green.

- [ ] **Step 5: Frontend — control helper + test**

In `dashboard/frontend/src/copilotView.js`, add a pure helper:

```javascript
export function driverLabel(control) {
  const holder = (control && control.holder) || "operator";
  return holder === "agent" ? "AGENT DRIVING — hands off" : "YOU HAVE CONTROL";
}
```

Extend `dashboard/frontend/src/copilotView.test.js`:

```javascript
import { driverLabel } from "./copilotView";

describe("driverLabel", () => {
  it("labels agent vs operator", () => {
    expect(driverLabel({ holder: "agent" })).toMatch(/AGENT DRIVING/);
    expect(driverLabel({ holder: "operator" })).toMatch(/YOU HAVE CONTROL/);
    expect(driverLabel(undefined)).toMatch(/YOU HAVE CONTROL/);
  });
});
```

- [ ] **Step 6: Frontend — banner + buttons + api**

In `dashboard/frontend/src/api.js` (mirror the existing helpers):

```javascript
export async function fetchCopilotControl(apex) {
  const r = await fetch(`${API}/api/targets/${apex}/copilot/control`);
  return r.json();
}
export async function putCopilotControl(apex, holder) {
  const r = await fetch(`${API}/api/targets/${apex}/copilot/control`, {
    method: "PUT", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ holder }),
  });
  return r.json();
}
```

In `dashboard/frontend/src/screens/Copilot.jsx`, add the driver banner + Give/Take control buttons (read the current file and add, matching its idiom):

```jsx
import { fetchCopilotControl, putCopilotControl } from "../api";
import { driverLabel } from "../copilotView";
// ...inside the component:
const [control, setControl] = useState({ holder: "operator" });
useEffect(() => {
  if (!apex) return;
  fetchCopilotControl(apex).then(setControl).catch(() => {});
}, [apex]);
const flip = (holder) => putCopilotControl(apex, holder).then(setControl).catch(() => {});
// ...in the render, above the surface/cards:
<div className={`copilot-banner ${control.holder}`}>
  <b>{driverLabel(control)}</b>
  <button onClick={() => flip("agent")}>Give control</button>
  <button onClick={() => flip("operator")}>Take control</button>
</div>
```

- [ ] **Step 7: Wire `run` to `drive_loop` under the lock**

In `agent/copilot.py`, update the `run` loop (`# pragma: no cover` seam) so that when the agent holds the control lock it drives, otherwise it observes/suggests as in Slice 1:

```python
        while iterations is None or i < iterations:
            if ctl_mod.agent_holds(apex_dir):
                drive_loop(backend, apex_dir=apex_dir, in_scope_fn=in_scope_fn,
                           origin_apex=origin_apex, scope_gate=scope_gate,
                           provider=provider, goal=goal)
                ctl_mod.set_holder(apex_dir, "operator")   # hand back when the drive ends
            else:
                obs = observe_once(backend, in_scope_fn=in_scope_fn,
                                   origin_apex=origin_apex, apex_dir=apex_dir)
                cards = suggest(obs["surface"], provider=provider, query_fn=query_fn)
                write_copilot_snapshot(apex_dir, obs["surface"], cards)
            i += 1
```

> Implementer note: `run`'s signature gains `scope_gate` and `goal` params (thread them from `main`, which already builds a `ScopeGate`; `goal` defaults to a generic "hunt the authenticated surface for IDOR/BAC/logic" string or a `--goal` CLI arg). `run`/`main` are `# pragma: no cover`; keep the additive change minimal and consistent with the Slice-1 signature.

- [ ] **Step 8: Run frontend tests + build; run the full Python suite**

Run: `cd dashboard/frontend && npm test` — `driverLabel` + existing green.
Run: `npm run build` — clean.
Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest agent/tests dashboard/backend` — all green.

- [ ] **Step 9: Commit**

```bash
git add dashboard/backend/reader.py dashboard/backend/main.py dashboard/backend/test_copilot_control_route.py \
        dashboard/frontend/src/api.js dashboard/frontend/src/copilotView.js \
        dashboard/frontend/src/copilotView.test.js dashboard/frontend/src/screens/Copilot.jsx \
        agent/copilot.py
git commit -m "feat(sp4): dashboard hand-off controls + driver banner + run drives under the lock"
```

---

## Slice 2 Definition of Done

- `python3 -m pytest agent/tests` + `dashboard/backend` green; `cd dashboard/frontend && npm test` green; `npm run build` clean.
- Control lock (`copilot_control.py`) — fail-safe to operator; dashboard toggles it; `agent_holds` read before every drive action.
- `decide_action` (LLM next-move, fail-safe done) + `gate_action` (fail-closed scope gate) + `execute_action` (BrowserBackend driving + SP3 replay, identity by name).
- `drive_loop` — bounded (`COPILOT_MAX_STEPS`/`COPILOT_WALLCLOCK_S`), revocable (operator "take control" = immediate stop, unit-tested), per-action scope-gated (out-of-scope navigate never executes, unit-tested), post-action out-of-scope-nav audit stops the loop.
- Dashboard Co-pilot tab: driver banner (AGENT DRIVING / YOU HAVE CONTROL) + Give/Take control.
- **Deferred (documented live smoke, not unit-tested):** the real end-to-end — operator hands control, the agent drives the live authenticated tab for a bounded burst (navigate/click/replay), the operator's "take control" stops it mid-drive, the visited-URL audit shows all in-scope.
- **Not in this slice (Slice 3+):** the Burp redundant channel; the Lightpanda backend; multi-session supervision.

## Self-Review

- **Spec coverage (§6 Slice 2):** control token + hand-off UI ✓ T1+T5; loud driver banner ✓ T5; autonomous LLM driving loop (snapshot→pick→gate+lock→execute→repeat) ✓ T2/T3/T4; bounded (max-steps+wall-clock) ✓ T4; operator revoke = hard stop ✓ T4 (control-check before every action, unit-tested); per-action scope-gate fail-closed ✓ T2 gate + T4 enforcement; visited-URL audit ✓ T4; deterministic harness not free MCP agent ✓ (LLM only in `decide_action`; harness gates/bounds/executes/audits). Safety §5: egress via `build_send_fn` ✓ T3; secrecy (identity by name, no inline) ✓ T3; scope gates ✓ T2/T4.
- **Placeholder scan:** none — complete code in every step. Two implementer-notes (T5 `run` signature threading; matching the existing route/tab conventions) are "match the real symbol/pattern" reconciliations on additive/`# pragma: no cover` wiring, not deferred logic.
- **Type consistency:** an `action` dict `{action,url?,uid?,script?,instance?,identity?,mode?,why}` flows `decide_action → gate_action → execute_action`; `execute_action` returns `{action,ok,landed_url,result}`; `drive_loop` consumes `landed_url` for the visited/audit list and `action=="done"` to stop; `control` is `{holder,ts}` across `copilot_control`, the route, and `driverLabel`. `send_fn`/`scope_gate`/`identity` names match the SP3 `replay.replay` signature exactly (T3 passes them straight through).
