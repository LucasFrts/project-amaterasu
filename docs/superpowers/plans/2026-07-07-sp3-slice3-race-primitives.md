# SP3 Slice 3 — Race / concurrency primitives — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add the three race/concurrency primitives — `burst`, `cross_burst`, `sequence` — on top of the slice-2 single-request `replay`, each emitting a deterministic race verdict, with concurrency behind an injected executor so tests never flake.

**Architecture:** All three live in `agent/replay.py` (per spec §4.5). `burst` fires N copies of a captured state-changing request as one identity; `cross_burst` alternates two identities; `sequence` replays an ordered chain and flags a step that should have been denied but succeeded. Concurrency is an injected `executor(shots, *, timeout)` seam (a real `ThreadPoolExecutor`-based default; a deterministic sequential fake in tests). Every primitive routes each request through slice-2 `replay`, so the scope + destructive gates already apply. The LLM-proposed chain / flow-walk wiring and the sweep are slice 4.

**Tech Stack:** Python 3, pytest, `concurrent.futures` (stdlib). No new deps. Builds on `agent/replay.py` (slice 2) and `agent/config.py`.

## Global Constraints

- **Package rooting:** imports are `amaterasu.agent.*`. Tests run **from inside the repo** (`cd amaterasu && python3 -m pytest agent/tests/...`); `conftest.py` roots imports — no `PYTHONPATH`.
- **Determinism:** concurrency is behind an injected `executor(shots: list[callable], *, timeout) -> list` seam. Tests inject a **sequential** fake so results are deterministic — no real thread races in the test suite.
- **Gates reused, not re-implemented:** every request goes through slice-2 `replay.replay`, so scope + Host-header + destructive gates already apply. A race burst mutates state → each shot's `replay` needs `confirm=True`; without it, `replay` refuses every shot (a refused shot is NOT a success). `confirm` threads through every primitive, defaulting `False` (safe).
- **Race verdict shape:** all primitives return a dict with at least `{vuln_class: "race", mode, signal: bool, confidence: "strong"|"none", why}`. `signal=True` ⇒ `confidence="strong"`.
- **Constants, not env:** new tunables go in `agent/config.py` in the SP3 §4.3 block.
- **`send_fn` is still the injected transport** (slice-4 egress) — no network in this module.
- **Spec:** `docs/superpowers/specs/2026-07-07-sp3-stateful-replay-harness-design.md` §4.5 (race primitives) and §5 (safety).
- **Slice-3 note on the `sequence` interface:** the spec sketches `sequence(instances[], identities[])` (parallel arrays). This plan uses a richer `steps: list[dict]` (`{instance, identity, expect_deny}`) instead, so the anomaly signal can be tied deterministically to the caller's intent (the LLM/flow-walk marks which step it expects to be denied). This supersedes the parallel-array sketch.

---

### Task 1: Config + race helpers + `burst`

**Files:**
- Modify: `agent/config.py` (append in the SP3 §4.3 block, after `OWNER_TOKEN_MIN_LEN`)
- Modify: `agent/replay.py` (add helpers + `burst`; extend the config import)
- Test: `agent/tests/test_race.py` (create)

**Interfaces:**
- Consumes: `replay.replay` (slice 2), the new config constants.
- Produces:
  - `config.RACE_BURST_N: int`, `config.RACE_TIMEOUT: int`,
    `config.REPLAY_EXPECTED_MAX_SUCCESS: int`, `config.SEQUENCE_MAX_STEPS: int`.
  - `replay._is_success(resp: dict | None) -> bool` — 2xx and not refused.
  - `replay._default_executor(shots: list, *, timeout) -> list` — run each 0-arg
    callable concurrently (ThreadPoolExecutor), results in submission order,
    exception → `None`.
  - `replay._race_verdict(mode, *, n, successes, expected_max, signal, results) -> dict`.
  - `replay.burst(instance, *, identity, scope_gate, send_fn, n=None, executor=None,
    confirm=False, expected_max=None, timeout=None) -> dict` — fire N copies as one
    identity; `signal = successes > expected_max`.

- [ ] **Step 1: Write the failing test**

Create `agent/tests/test_race.py`:

```python
from amaterasu.agent import replay
from amaterasu.agent.scope_gate import ScopeGate

CTX_A = {"name": "userA", "cookies": {"sid": "A"}, "headers": {},
         "origin_apex": "x.test"}
GET_INST = {"method": "GET", "url": "https://x.test/api/claim/8412",
            "headers": {}, "body": None}
POST_INST = {**GET_INST, "method": "POST"}


def _seq_executor(shots, *, timeout):
    # deterministic: run each shot in order, no real threads
    return [s() for s in shots]


def _always(status):
    def send_fn(method, url, headers, body):
        return {"status": status, "headers": {}, "body": ""}
    return send_fn


def _first_ok_then_429():
    state = {"n": 0}

    def send_fn(method, url, headers, body):
        state["n"] += 1
        return {"status": 200 if state["n"] == 1 else 429, "headers": {}, "body": ""}
    return send_fn


def test_default_executor_runs_all_in_order():
    assert replay._default_executor([lambda: 1, lambda: 2, lambda: 3], timeout=2) == [1, 2, 3]


def test_burst_signals_when_more_than_one_success():
    v = replay.burst(GET_INST, identity=CTX_A, scope_gate=ScopeGate(["x.test"]),
                     send_fn=_always(200), n=3, executor=_seq_executor)
    assert v["vuln_class"] == "race" and v["mode"] == "burst"
    assert v["successes"] == 3 and v["signal"] is True and v["confidence"] == "strong"


def test_burst_no_signal_when_rate_limited_to_one():
    v = replay.burst(GET_INST, identity=CTX_A, scope_gate=ScopeGate(["x.test"]),
                     send_fn=_first_ok_then_429(), n=3, executor=_seq_executor)
    assert v["successes"] == 1 and v["signal"] is False and v["confidence"] == "none"


def test_burst_destructive_without_confirm_refuses_all():
    v = replay.burst(POST_INST, identity=CTX_A, scope_gate=ScopeGate(["x.test"]),
                     send_fn=_always(200), n=3, executor=_seq_executor)
    assert v["successes"] == 0 and v["signal"] is False
    assert v["statuses"] == ["refused", "refused", "refused"]
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_race.py -v`
Expected: FAIL — `has no attribute '_default_executor'` / `'burst'`.

- [ ] **Step 3: Add config constants**

In `agent/config.py`, in the SP3 §4.3 block after the `OWNER_TOKEN_MIN_LEN = 4 ...` line:

```python
# ── SP3 §4.5 race / concurrency primitives ───────────────────────────────────
RACE_BURST_N = 20               # copies per burst
RACE_TIMEOUT = 10               # seconds, whole burst
REPLAY_EXPECTED_MAX_SUCCESS = 1  # successes above this in a burst = race signal
SEQUENCE_MAX_STEPS = 6          # max steps in an ordered chain
```

- [ ] **Step 4: Implement helpers + `burst` in `agent/replay.py`**

Extend the config import at the top of `agent/replay.py`:

```python
from amaterasu.agent.config import (NON_IDEMPOTENT_METHODS, RACE_BURST_N,
                                     RACE_TIMEOUT, REPLAY_EXPECTED_MAX_SUCCESS,
                                     SEQUENCE_MAX_STEPS)
```

Append to `agent/replay.py`:

```python
# ── SP3 §4.5 race / concurrency primitives ───────────────────────────────────

def _is_success(resp) -> bool:
    """A non-refused 2xx response counts as a race success."""
    if not resp or resp.get("refused"):
        return False
    return 200 <= int(resp.get("status", 0) or 0) < 300


def _default_executor(shots: list, *, timeout) -> list:
    """Run each 0-arg callable in `shots` concurrently; return results in submission
    order (exception -> None). The injected seam so tests stay deterministic."""
    from concurrent.futures import ThreadPoolExecutor
    out: list = []
    with ThreadPoolExecutor(max_workers=max(1, len(shots))) as ex:
        futs = [ex.submit(s) for s in shots]
        for f in futs:
            try:
                out.append(f.result(timeout=timeout))
            except Exception:
                out.append(None)
    return out


def _statuses(results) -> list:
    out = []
    for r in results:
        r = r or {}
        out.append("refused" if r.get("refused") else r.get("status"))
    return out


def _race_verdict(mode, *, n, successes, expected_max, signal, results) -> dict:
    return {"vuln_class": "race", "mode": mode, "n": n, "successes": successes,
            "expected_max": expected_max, "signal": signal,
            "confidence": "strong" if signal else "none",
            "statuses": _statuses(results),
            "why": (f"{successes}/{n} concurrent {mode} requests succeeded "
                    f"(expected <= {expected_max}) -> "
                    + ("race window" if signal else "no race"))}


def burst(instance, *, identity, scope_gate, send_fn, n=None, executor=None,
          confirm=False, expected_max=None, timeout=None) -> dict:
    """Fire N concurrent copies of one captured request as `identity` and flag a
    race when more than `expected_max` succeed (double-spend / coupon reuse). Each
    copy routes through replay() (scope + destructive gates apply; a mutating burst
    needs confirm=True). Concurrency is the injected executor seam."""
    n = RACE_BURST_N if n is None else n
    expected_max = REPLAY_EXPECTED_MAX_SUCCESS if expected_max is None else expected_max
    timeout = RACE_TIMEOUT if timeout is None else timeout
    executor = _default_executor if executor is None else executor

    def shot():
        return replay(instance, identity=identity, scope_gate=scope_gate,
                      send_fn=send_fn, confirm=confirm)
    results = executor([shot] * n, timeout=timeout)
    successes = sum(1 for r in results if _is_success(r))
    return _race_verdict("burst", n=n, successes=successes,
                         expected_max=expected_max, signal=successes > expected_max,
                         results=results)
```

- [ ] **Step 5: Run tests to verify they pass**

Run: `python3 -m pytest agent/tests/test_race.py -v`
Expected: 4 passed.

- [ ] **Step 6: Commit**

```bash
git add agent/config.py agent/replay.py agent/tests/test_race.py
git commit -m "feat(sp3): race burst primitive + executor seam + config"
```

---

### Task 2: `cross_burst`

**Files:**
- Modify: `agent/replay.py` (add `cross_burst`)
- Test: `agent/tests/test_race.py` (append)

**Interfaces:**
- Consumes: `replay.replay`, `replay._default_executor`, `replay._race_verdict`,
  `replay._is_success` (Task 1).
- Produces:
  - `replay.cross_burst(instance, *, owner_identity, other_identity, scope_gate,
    send_fn, n=None, executor=None, confirm=False, expected_max=None,
    timeout=None) -> dict` — N concurrent copies alternating owner/other identity
    (even index → owner, odd → other); same success-count signal, `mode="cross-burst"`.

- [ ] **Step 1: Write the failing test**

Append to `agent/tests/test_race.py`:

```python
CTX_B = {"name": "userB", "cookies": {"sid": "B"}, "headers": {},
         "origin_apex": "x.test"}


def _cookie_recorder():
    seen = []

    def send_fn(method, url, headers, body):
        seen.append(headers.get("Cookie"))
        return {"status": 200, "headers": {}, "body": ""}
    return send_fn, seen


def test_cross_burst_alternates_two_identities():
    send_fn, seen = _cookie_recorder()
    v = replay.cross_burst(GET_INST, owner_identity=CTX_A, other_identity=CTX_B,
                           scope_gate=ScopeGate(["x.test"]), send_fn=send_fn,
                           n=4, executor=_seq_executor)
    # even idx -> A, odd idx -> B (guards the closure late-binding bug too)
    assert seen == ["sid=A", "sid=B", "sid=A", "sid=B"]
    assert v["mode"] == "cross-burst" and v["successes"] == 4 and v["signal"] is True
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_race.py -k cross_burst -v`
Expected: FAIL — `has no attribute 'cross_burst'`.

- [ ] **Step 3: Implement**

Append to `agent/replay.py`:

```python
def cross_burst(instance, *, owner_identity, other_identity, scope_gate, send_fn,
                n=None, executor=None, confirm=False, expected_max=None,
                timeout=None) -> dict:
    """N concurrent copies alternating owner/other identity — a race that needs two
    accounts (e.g. two users claiming one limited resource). Even shots use the
    owner, odd shots the other; same >expected_max success signal."""
    n = RACE_BURST_N if n is None else n
    expected_max = REPLAY_EXPECTED_MAX_SUCCESS if expected_max is None else expected_max
    timeout = RACE_TIMEOUT if timeout is None else timeout
    executor = _default_executor if executor is None else executor

    def _mk(idc):
        # idc bound per-shot (default arg) so the executor can't late-bind it
        def shot(idc=idc):
            return replay(instance, identity=idc, scope_gate=scope_gate,
                          send_fn=send_fn, confirm=confirm)
        return shot
    shots = [_mk(owner_identity if i % 2 == 0 else other_identity) for i in range(n)]
    results = executor(shots, timeout=timeout)
    successes = sum(1 for r in results if _is_success(r))
    return _race_verdict("cross-burst", n=n, successes=successes,
                         expected_max=expected_max, signal=successes > expected_max,
                         results=results)
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest agent/tests/test_race.py -v`
Expected: 5 passed.

- [ ] **Step 5: Commit**

```bash
git add agent/replay.py agent/tests/test_race.py
git commit -m "feat(sp3): cross_burst — two-identity race primitive"
```

---

### Task 3: `sequence` + full suite

**Files:**
- Modify: `agent/replay.py` (add `sequence`)
- Test: `agent/tests/test_race.py` (append)

**Interfaces:**
- Consumes: `replay.replay`, `replay._is_success` (Task 1),
  `config.SEQUENCE_MAX_STEPS`.
- Produces:
  - `replay.sequence(steps: list[dict], *, scope_gate, send_fn, confirm=False,
    max_steps=None) -> dict` — replay an ordered chain (each `step` is
    `{instance, identity, expect_deny}`), bounded by `max_steps`. A step marked
    `expect_deny=True` that returns a 2xx is an anomaly (a gate that should have
    blocked didn't). Returns `{vuln_class:"race", mode:"sequence", steps:[...],
    signal, confidence, why}`.

- [ ] **Step 1: Write the failing test**

Append to `agent/tests/test_race.py`:

```python
def test_sequence_flags_anomaly_when_expected_deny_succeeds():
    steps = [{"instance": GET_INST, "identity": CTX_A},
             {"instance": GET_INST, "identity": CTX_A, "expect_deny": True}]
    v = replay.sequence(steps, scope_gate=ScopeGate(["x.test"]), send_fn=_always(200))
    assert v["mode"] == "sequence" and v["signal"] is True
    assert v["steps"][1]["anomaly"] is True and v["confidence"] == "strong"


def test_sequence_no_anomaly_when_expected_deny_is_denied():
    steps = [{"instance": GET_INST, "identity": CTX_A, "expect_deny": True}]
    v = replay.sequence(steps, scope_gate=ScopeGate(["x.test"]), send_fn=_always(403))
    assert v["signal"] is False and v["steps"][0]["anomaly"] is False


def test_sequence_respects_max_steps():
    steps = [{"instance": GET_INST, "identity": CTX_A} for _ in range(10)]
    v = replay.sequence(steps, scope_gate=ScopeGate(["x.test"]), send_fn=_always(200),
                        max_steps=3)
    assert len(v["steps"]) == 3


def test_sequence_destructive_step_refused_is_not_anomaly():
    steps = [{"instance": POST_INST, "identity": CTX_A, "expect_deny": True}]
    v = replay.sequence(steps, scope_gate=ScopeGate(["x.test"]), send_fn=_always(200))
    assert v["steps"][0]["refused"] == "destructive-needs-confirm"
    assert v["steps"][0]["anomaly"] is False and v["signal"] is False
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_race.py -k sequence -v`
Expected: FAIL — `has no attribute 'sequence'`.

- [ ] **Step 3: Implement**

Append to `agent/replay.py`:

```python
def sequence(steps: list, *, scope_gate, send_fn, confirm=False,
             max_steps=None) -> dict:
    """Replay an ordered chain to exploit a state transition (business logic).
    Each step is {instance, identity, expect_deny}. Executed in order, bounded by
    max_steps. A step marked expect_deny that returns 2xx is an anomaly — a gate
    that should have blocked it didn't. The chain is LLM-proposed (flow-walk, slice
    4); the engine executes it deterministically."""
    max_steps = SEQUENCE_MAX_STEPS if max_steps is None else max_steps
    out: list = []
    for step in (steps or [])[:max_steps]:
        resp = replay(step["instance"], identity=step.get("identity"),
                      scope_gate=scope_gate, send_fn=send_fn, confirm=confirm) or {}
        expect_deny = bool(step.get("expect_deny"))
        anomaly = expect_deny and _is_success(resp)
        out.append({"status": resp.get("status"), "refused": resp.get("refused"),
                    "expect_deny": expect_deny, "anomaly": anomaly})
    signal = any(s["anomaly"] for s in out)
    return {"vuln_class": "race", "mode": "sequence", "steps": out, "signal": signal,
            "confidence": "strong" if signal else "none",
            "why": ("a step expected to be denied returned success "
                    "(state-transition flaw)" if signal else "no sequence anomaly")}
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest agent/tests/test_race.py -v`
Expected: 9 passed.

- [ ] **Step 5: Run the full agent suite (no regressions)**

Run: `python3 -m pytest agent/tests`
Expected: all pass (slice-2 525 + the new race tests).

- [ ] **Step 6: Commit**

```bash
git add agent/replay.py agent/tests/test_race.py
git commit -m "feat(sp3): sequence — ordered-chain race primitive with anomaly signal"
```

---

## Slice-3 Definition of Done

- `python3 -m pytest agent/tests/test_race.py` — 9 passed.
- `python3 -m pytest agent/tests` — full agent suite green.
- `agent/replay.py`: `burst`, `cross_burst`, `sequence`, backed by `_default_executor`
  (injected seam), `_is_success`, `_race_verdict`.
- Every primitive routes through slice-2 `replay` (scope + destructive gates apply;
  a mutating burst/step without `confirm=True` is refused, not counted).
- Concurrency is deterministic in tests (injected sequential executor).
- **Deferred to slice 4 (unchanged):** the LLM/flow-walk chain proposal that fills
  `steps` + `expect_deny`, the real egress `send_fn`, the sweep + `cases_to_surface`
  (race verdicts → `replay_case` items), and the `auth_hunt` wiring.

## Self-Review

- **Spec coverage (§4.5):** `burst` (N copies, >expected_max signal) ✓ (T1),
  `cross_burst` (alternating identities) ✓ (T2), `sequence` (ordered chain, bounded
  by `SEQUENCE_MAX_STEPS`, anomaly signal) ✓ (T3), all emit a `vuln_class:"race"`
  verdict ✓, injectable executor so tests never flake ✓ (T1 `_seq_executor`). The
  `sequence` interface uses `steps: list[dict]` with `expect_deny` instead of the
  spec's parallel-array sketch — a deliberate improvement (Global Constraints note),
  so the anomaly signal is deterministic and tied to the caller's intent.
- **Safety (§5):** destructive guard is inherited from `replay` and explicitly tested
  (T1 `burst` POST refused, T3 destructive step not an anomaly) — a mutating race
  cannot fire without `confirm=True`.
- **Placeholder scan:** none — every step has full code + exact commands.
- **Type consistency:** `_is_success`/`_race_verdict`/`_default_executor` are defined
  in T1 and reused verbatim by `cross_burst` (T2). Response record shape
  `{status, headers, body, refused?}` matches slice-2 `replay` output. The
  closure-capture guard (`idc=idc` default arg) in `cross_burst` is covered by the
  alternation test, which would fail under late-binding.
