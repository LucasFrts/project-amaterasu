# Hybrid-default + Ollama circuit-breaker Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make `hybrid` the default provider and add a per-run circuit-breaker that latches the local ollama tier OFF after repeated failures, while holding the eval baseline on deepseek.

**Architecture:** Three independent edits — a config/argparse default flip, a HybridProvider fallback-state change, and an eval default pin — each with a focused unit test. No new LLM phase; deterministic provider-selection + provider state machine only.

**Tech Stack:** Python 3, pytest. Modules: `agent/config.py`, `agent/orchestrator.py`, `agent/ollama_provider.py`, `eval/run_eval.py`.

**Spec:** docs/superpowers/specs/2026-10-19-hybrid-default-ollama-circuit-breaker-design.md

## Global Constraints

- `--mock` stays offline and deterministic; no task changes mock fakes or makes mock touch a network.
- No new CHEAP-tier phase assignments in `config.PHASE_MODELS` / `model_for` — the flip is the only reason ollama starts running; which steps are CHEAP is unchanged.
- `LOCAL_DEAD_CONSECUTIVE_CAP` is the single source of the breaker threshold; do not hardcode 3.
- Telemetry failures must never break a hunt — every `event_log`/`subsystem` emit stays in a swallowing `try/except`, matching the existing `_record`/`_emit_provider_health`.

## Review Focus

- **Latched run still pays the local tax** — after the breaker trips, a CHEAP call must skip `_complete_ollama` entirely (no 60s probe). Pinned by Task 2's `test_latched_off_skips_local_probe` (asserts the ollama-call fn is not invoked after latch).
- **A later local success un-latches** — the latch is sticky per run; once off, no local attempt is made so no success can reset it. Pinned by Task 2's `test_latch_is_sticky_no_local_after_trip`.
- **Eval silently inherits hybrid** — run_eval with no `--provider` must pin deepseek, not inherit the new orchestrator default. Pinned by Task 3's `test_run_eval_default_provider_is_deepseek`.
- **`--mock` + hybrid default** — a mock run with the new default must not construct a real HybridProvider or touch ollama. Pinned by Task 1's `test_main_mock_ignores_hybrid_default` (mock path builds no network provider).
- **Explicit `--provider deepseek` still works** — the flip changes only the default; an explicit choice is honored verbatim. Pinned by Task 1's `test_provider_explicit_deepseek_honored`.

---

### Task 1: Flip the default provider to hybrid

**Files:**
- Modify: `agent/config.py` (DEFAULT_PROVIDER)
- Modify: `agent/orchestrator.py:2797` (`--provider` argparse default + help)
- Modify: `.env.example`, `CLAUDE.md` (provider-default note)
- Test: `agent/tests/test_provider_default.py`

**Interfaces:**
- Consumes: `orchestrator._build_parser()`, `orchestrator._make_provider(name, ...)`, `config.DEFAULT_PROVIDER`.
- Produces: argparse default `"hybrid"`; `config.DEFAULT_PROVIDER == "hybrid"`.

- [ ] **Step 1: Write the failing tests**

```python
# agent/tests/test_provider_default.py
from amaterasu.agent import orchestrator
from amaterasu.agent import config

def test_parser_provider_defaults_to_hybrid():
    args = orchestrator._build_parser().parse_args(["apex.com", "--scope", "x"])
    assert args.provider == "hybrid"

def test_config_default_provider_is_hybrid():
    assert config.DEFAULT_PROVIDER == "hybrid"

def test_provider_explicit_deepseek_honored():
    args = orchestrator._build_parser().parse_args(
        ["apex.com", "--scope", "x", "--provider", "deepseek"])
    assert args.provider == "deepseek"
```

- [ ] **Step 2: Run to verify they fail**

Run: `python3 -m pytest agent/tests/test_provider_default.py -v`
Expected: FAIL — `assert 'deepseek' == 'hybrid'` on the first two.

- [ ] **Step 3: Flip the defaults**

In `agent/config.py` set `DEFAULT_PROVIDER = "hybrid"`.
In `agent/orchestrator.py` change the `--provider` argument `default="deepseek"` → `default="hybrid"` and extend its help to name the three tiers (ollama CHEAP → deepseek → opus-senior) and state hybrid is the default.

- [ ] **Step 4: Run to verify they pass**

Run: `python3 -m pytest agent/tests/test_provider_default.py -v`
Expected: PASS (3/3).

- [ ] **Step 5: Update the docs prose**

`.env.example`: adjust the provider note to say hybrid is the default (ollama CHEAP tier local, deepseek bulk/fallback, opus senior). `CLAUDE.md`: in the per-phase/provider section, change "Provider default is **DeepSeek**" to reflect hybrid-default + the fallback chain. Prose only — no code.

- [ ] **Step 6: Run the mock-path regression + commit**

Run: `python3 -m pytest agent/tests/test_provider_default.py agent/tests -k "mock or provider" -v`
Expected: PASS, including existing mock tests (mock path must not build a network provider under the new default).

```bash
git add agent/config.py agent/orchestrator.py .env.example CLAUDE.md agent/tests/test_provider_default.py
git commit -m "feat(config): default --provider to hybrid (ollama+deepseek+opus 3-way)"
```

---

### Task 2: HybridProvider circuit-breaker (latch local off after cap failures)

**Files:**
- Modify: `agent/ollama_provider.py` (`HybridProvider.__init__`, `.complete`, new latch emit)
- Test: `agent/tests/test_hybrid_circuit_breaker.py`

**Interfaces:**
- Consumes: `config.LOCAL_DEAD_CONSECUTIVE_CAP`, `config.MODEL_CHEAP`, the `_OllamaCaller` ctor `(deepseek, *, base_url, model, post_fn=None, event_log=None)`, and `HybridProvider.complete(prompt, *, model, max_turns, timeout, tools_on, thinking)`.
- Produces: `HybridProvider._local_latched_off: bool`; after `LOCAL_DEAD_CONSECUTIVE_CAP` consecutive CHEAP-tier local failures, `complete()` on a CHEAP model routes straight to deepseek without calling `_complete_ollama`.

- [ ] **Step 1: Write the failing tests**

Use a fake deepseek (records `complete` calls, returns a sentinel) and a `post_fn` / monkeypatched `_complete_ollama` that always raises, so every local attempt is a failure. `CAP = config.LOCAL_DEAD_CONSECUTIVE_CAP`.

```python
# agent/tests/test_hybrid_circuit_breaker.py
from amaterasu.agent.ollama_provider import HybridProvider
from amaterasu.agent.config import MODEL_CHEAP, LOCAL_DEAD_CONSECUTIVE_CAP as CAP

def _hybrid(monkeypatch, local_calls):
    # fake deepseek with the attrs _OllamaCaller reads
    import types
    ds = types.SimpleNamespace(
        _executor=object(), event_log=None, last_cost_usd=None, last_thoughts=None,
        complete=lambda *a, **k: "DS", close=lambda: None)
    h = HybridProvider(ds, base_url="http://x/v1", model="m")
    def boom(*a, **k):
        local_calls.append(1); raise RuntimeError("local dead")
    monkeypatch.setattr(h, "_complete_ollama", boom)
    return h

def test_latch_trips_after_cap_consecutive_failures(monkeypatch):
    calls = []
    h = _hybrid(monkeypatch, calls)
    for _ in range(CAP):
        assert h.complete("p", model=MODEL_CHEAP) == "DS"
    assert h._local_latched_off is True
    assert len(calls) == CAP  # local attempted exactly CAP times, then latched

def test_latched_off_skips_local_probe(monkeypatch):
    calls = []
    h = _hybrid(monkeypatch, calls)
    for _ in range(CAP):
        h.complete("p", model=MODEL_CHEAP)
    before = len(calls)
    h.complete("p", model=MODEL_CHEAP)   # post-latch
    assert len(calls) == before          # no further local attempt

def test_latch_is_sticky_no_local_after_trip(monkeypatch):
    calls = []
    h = _hybrid(monkeypatch, calls)
    for _ in range(CAP):
        h.complete("p", model=MODEL_CHEAP)
    # even many more cheap calls never touch local again
    for _ in range(5):
        assert h.complete("p", model=MODEL_CHEAP) == "DS"
    assert len(calls) == CAP
```

- [ ] **Step 2: Run to verify they fail**

Run: `python3 -m pytest agent/tests/test_hybrid_circuit_breaker.py -v`
Expected: FAIL — `AttributeError: '...HybridProvider' object has no attribute '_local_latched_off'` / local attempted every call (`len(calls) > CAP`).

- [ ] **Step 3: Implement the breaker**

In `HybridProvider.__init__` add `self._local_latched_off = False`.
In `complete()`:
- Change the local-attempt guard to `if model == MODEL_CHEAP and not self._local_latched_off:`.
- When the streak increment first reaches `LOCAL_DEAD_CONSECUTIVE_CAP`, set `self._local_latched_off = True` and emit a one-shot `subsystem("provider_hybrid_latch", local_dead=True, consecutive=self._local_dead_streak, model=self._ollama_model)` in a swallowing `try/except` (alongside the existing `_emit_provider_health` one-shot).
- When latched and a CHEAP call arrives, `self._record("deepseek", "latched_off")` before the deepseek delegation.
Keep the success path (`_local_dead_streak = 0`, `_local_health_warned = False`) unchanged — it is unreachable once latched, which is intended.

- [ ] **Step 4: Run to verify they pass**

Run: `python3 -m pytest agent/tests/test_hybrid_circuit_breaker.py -v`
Expected: PASS (3/3).

- [ ] **Step 5: Run the existing ollama-provider suite + commit**

Run: `python3 -m pytest agent/tests -k "ollama or hybrid or provider_health" -v`
Expected: PASS — existing streak/alarm tests unaffected.

```bash
git add agent/ollama_provider.py agent/tests/test_hybrid_circuit_breaker.py
git commit -m "feat(ollama): latch local tier off after cap consecutive failures (fall to deepseek for rest of run)"
```

---

### Task 3: Pin the eval baseline to deepseek

**Files:**
- Modify: `eval/run_eval.py:203` (`--provider` argparse default)
- Test: `eval/tests/test_run_eval_provider_pin.py`

**Interfaces:**
- Consumes: `run_eval`'s argparse builder (the `ap` in `main`/module). If the parser is built inside `main`, factor the one `--provider` default; do not restructure the CLI.
- Produces: run_eval `--provider` default `"deepseek"`.

- [ ] **Step 1: Write the failing test**

Parse run_eval's args with no `--provider` and assert the default is `"deepseek"`. Mirror how the existing eval tests obtain the parser (import the builder or call the arg-parsing entry with a minimal argv). Example shape:

```python
# eval/tests/test_run_eval_provider_pin.py
def test_run_eval_default_provider_is_deepseek():
    from amaterasu.eval import run_eval
    ap = run_eval._build_argparser() if hasattr(run_eval, "_build_argparser") else None
    assert ap is not None, "expose the argparser or adapt this test to run_eval's CLI shape"
    args = ap.parse_args(["juice-shop"])
    assert args.provider == "deepseek"
```

If run_eval has no separable parser builder, the step's real work is to add a tiny `_build_argparser()` that `main` also uses, so the default is unit-testable — the smallest change that makes the pin checkable.

- [ ] **Step 2: Run to verify it fails**

Run: `python3 -m pytest eval/tests/test_run_eval_provider_pin.py -v`
Expected: FAIL — default is `None` (or `AttributeError` if the builder must be added first).

- [ ] **Step 3: Pin the default**

Change `eval/run_eval.py` `--provider` argparse `default=None` → `default="deepseek"`. If a `_build_argparser()` extraction is needed for testability, do it minimally and have `main` call it. Add a one-line comment: the global orchestrator default is hybrid; eval pins deepseek so the benchmark stays comparable across SHAs unless an arm opts into hybrid explicitly.

- [ ] **Step 4: Run to verify it passes**

Run: `python3 -m pytest eval/tests/test_run_eval_provider_pin.py -v`
Expected: PASS.

- [ ] **Step 5: Run the eval test suite + commit**

Run: `python3 -m pytest eval/tests -v`
Expected: PASS (no regression in the mock wiring gate).

```bash
git add eval/run_eval.py eval/tests/test_run_eval_provider_pin.py
git commit -m "test(eval): pin --provider deepseek default so hybrid flip doesn't move the baseline"
```

---

## Final

After all tasks: full suite `python3 -m pytest agent/tests arsenal/tests eval/tests` must be green, then the whole-branch review.
