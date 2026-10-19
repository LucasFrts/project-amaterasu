# Claude-Opus Tiering + Strix Activation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Route the three low-volume judgment phases (senior consult, report, validate) to Claude opus with an immediate loud fallback to DeepSeek, on by default; and activate strix's AI on DeepSeek-pro with a subprocess timeout and a loopback-only gate.

**Architecture:** A new `FallbackProvider` wraps an opus primary (`ClaudeCodeProvider`) + a DeepSeek fallback; it uses fixed construction-time model ids and ignores the per-call `model=`, so the three call sites only swap the *provider object* — never the forbidden `_run_consult` signature. The same wrapper object (built as the default `senior_provider`) is threaded to senior, validate, and report. Strix gets `STRIX_LLM`/`LLM_API_KEY` auto-derived from `DEEPSEEK_API_KEY` in `load_env`, a `communicate(timeout=…)` guard, and a loopback/eval gate that runs it with `egress="direct"` and skips real targets until the (separate) egress seal.

**Tech Stack:** Python 3, pytest, existing `LLMProvider` Protocol + `run_agent` dispatch + `EventLog` telemetry + `arsenal/runner.py` container-agent launch.

**Spec:** `docs/superpowers/specs/2026-10-19-claude-tiering-strix-activation-design.md`

## Global Constraints

- **Never touch `_run_consult`'s signature or its call sites (~1740/1829)** — they carry 1c's `senior_provider/senior_model/verify_fn`. The wrapper is designed so `_run_consult` needs no change (it already does `_sp = senior_provider or provider`). Coordinate any other `orchestrator.py` edit with 1c; keep out of the hunt-region seams (~1483/~2015).
- **DeepSeek stays the default bulk tier and the universal fallback.** Opus is used only when `claude -p` actually returns content; an empty result (not logged in, rate-limited, timeout, error) falls back immediately.
- **`--mock` and DeepSeek-only runs must be unaffected** — no Claude construction under `--mock`; no network in any unit test (inject fakes).
- **7-Q gate stays the sole promoter.** Strix findings stay hypotheses-only.
- **Deferred, NOT in this plan:** the iptables egress seal that ungates strix on real targets; the ollama shared-embedder/hybrid-default/micro-step work.

## Review Focus

- **Claude unavailable (not logged in / rate-limited):** `claude -p` returns `""`; the wrapper must fall back to DeepSeek and the run must proceed, never error. → Task 1 `test_empty_primary_falls_back`.
- **DeepSeek fallback itself raises `LimitHit`:** the wrapper must catch it and not crash past the fallback. → Task 1 `test_fallback_limithit_does_not_escape`.
- **`--senior-provider none` (explicit opt-out) / `--mock`:** senior+validate+report must use the plain DeepSeek provider + their existing per-phase models, no wrapper. → Task 2 `test_senior_none_keeps_deepseek_everywhere`.
- **Strix hang (mis/unconfigured):** the subprocess must be killed at a wall-clock timeout and return nonzero, not block the run. → Task 4 `test_container_agent_times_out`.
- **Strix against a real (non-loopback) target:** the auto-phase must skip with a reason event, never launch, until the seal. → Task 5 `test_strix_skips_real_target`.

---

### Task 1: `FallbackProvider` wrapper

**Files:**
- Create: `agent/fallback_provider.py`
- Test: `agent/tests/test_fallback_provider.py`

**Interfaces:**
- Consumes: the `LLMProvider` Protocol (`agent/provider.py:9-11`, only method `complete(prompt, *, model, max_turns, timeout, tools_on, thinking) -> str`); `ClaudeCodeProvider.complete` returns `""` on failure (`provider.py:109-130`); `DeepSeekProvider.complete` can raise `LimitHit`; the loud-event shape `log.subsystem("provider_health", **fields)` (`ollama_provider.py:232-243`).
- Produces: `class FallbackProvider` with
  `__init__(self, primary, fallback, *, primary_model: str, fallback_model: str, event_log=None)`;
  `complete(self, prompt: str, *, model: str | None = None, max_turns: int = 40, timeout: int = 600, tools_on: bool = False, thinking=None) -> str`;
  a settable `event_log` **property** whose setter propagates to `primary.event_log` and `fallback.event_log`; and `close()` that forwards to both if present.

**Behavior:** `complete` ignores the incoming `model=` (the three call sites pass inconsistent ids). It calls `primary.complete(prompt, model=self._primary_model, …, thinking=thinking)` inside `try/except Exception` (treat any raise as empty). If the result is non-empty after `.strip()`, return it. Otherwise emit `provider_health(primary_failed=True, reason=<"empty"|"exception">, primary_model=…, fallback_model=…)` via the event-log guard pattern (swallow telemetry errors), then `return self._fallback.complete(prompt, model=self._fallback_model, …, thinking=thinking)` inside its own `try/except Exception: return ""` so a fallback `LimitHit` never escapes.

- [ ] **Step 1: Write the failing tests**

```python
# agent/tests/test_fallback_provider.py
from amaterasu.agent.fallback_provider import FallbackProvider

class _P:   # minimal fake provider
    def __init__(self, result=None, exc=None):
        self.result, self.exc, self.calls, self.event_log = result, exc, [], None
    def complete(self, prompt, *, model, max_turns=40, timeout=600, tools_on=False, thinking=None):
        self.calls.append(model)
        if self.exc: raise self.exc
        return self.result

class _Elog:
    def __init__(self): self.subs = []
    def subsystem(self, name, **f): self.subs.append({"name": name, **f})

def test_primary_ok_no_fallback():
    prim, fb = _P(result="OPUS ANSWER"), _P(result="DS")
    p = FallbackProvider(prim, fb, primary_model="claude-opus-5-5", fallback_model="deepseek-v4-pro")
    assert p.complete("x", model="ignored") == "OPUS ANSWER"
    assert prim.calls == ["claude-opus-5-5"] and fb.calls == []

def test_empty_primary_falls_back():
    elog = _Elog()
    prim, fb = _P(result="  "), _P(result="DS ANSWER")   # empty/whitespace -> fallback
    p = FallbackProvider(prim, fb, primary_model="claude-opus-5-5",
                         fallback_model="deepseek-v4-pro", event_log=elog)
    assert p.complete("x", model="ignored") == "DS ANSWER"
    assert fb.calls == ["deepseek-v4-pro"]
    assert any(s["name"] == "provider_health" and s["primary_failed"] for s in elog.subs)

def test_exception_primary_falls_back():
    prim, fb = _P(exc=RuntimeError("boom")), _P(result="DS ANSWER")
    p = FallbackProvider(prim, fb, primary_model="o", fallback_model="d")
    assert p.complete("x", model="m") == "DS ANSWER"

def test_fallback_limithit_does_not_escape():
    prim, fb = _P(result=""), _P(exc=RuntimeError("LimitHit"))
    p = FallbackProvider(prim, fb, primary_model="o", fallback_model="d")
    assert p.complete("x", model="m") == ""   # never raises

def test_event_log_setter_propagates():
    prim, fb = _P(), _P()
    p = FallbackProvider(prim, fb, primary_model="o", fallback_model="d")
    sentinel = object(); p.event_log = sentinel
    assert prim.event_log is sentinel and fb.event_log is sentinel
```

- [ ] **Step 2: Run to verify they fail** — `cd amaterasu && python3 -m pytest agent/tests/test_fallback_provider.py -q` → FAIL (module missing).
- [ ] **Step 3: Implement `agent/fallback_provider.py`** per the Behavior above.
- [ ] **Step 4: Run to verify they pass** — same command → PASS (5).
- [ ] **Step 5: Commit** — `git add agent/fallback_provider.py agent/tests/test_fallback_provider.py` / `git commit -m "feat(agent): FallbackProvider (opus primary -> deepseek fallback, loud)"`

---

### Task 2: Default-on opus routing for senior / validate / report

**Files:**
- Modify: `agent/orchestrator.py` (senior_provider construction ~3017-3020; `--senior-provider` default ~2749; `run()` body: senior_provider event_log wiring; the validate call site in `run()` that calls `_validate_candidate(..., provider=…)`; the report dispatch ~2651-2654)
- Test: `agent/tests/test_opus_routing.py` (new)

**Interfaces:**
- Consumes: `FallbackProvider` (Task 1); `_make_provider(name, *, in_scope, mcp_config, allowed_tools)` (`orchestrator.py:2691-2715`); `MODEL_HEAVY`/`MODEL_MID` (`config.py`); the existing main-provider event_log wiring pattern (`orchestrator.py:1206-1207`); `_run_consult`'s existing `_sp = senior_provider or provider` (unchanged).
- Produces: `senior_provider` is, by default (not `--mock`, `--senior-provider` ≠ `none`), a `FallbackProvider(primary=ClaudeCodeProvider(opus), fallback=<main deepseek provider>, primary_model=args.senior_model, fallback_model=MODEL_MID)`. The same object reaches senior (already), validate (`_validate_candidate(provider=senior_provider or provider)`), and report (`provider=(senior_provider or provider)`).

**Decisions baked in (from spec):** `--senior-provider` default changes `"none"→"claude-code"` (opus default-on); availability is implicit (unavailable Claude → `""` → immediate DeepSeek fallback inside the wrapper); fallback_model is `MODEL_MID` (deepseek-v4-pro).

- [ ] **Step 1: Write the failing tests** (mirror `agent/tests/test_senior_provider.py`'s FakeProvider routing + `agent/tests/test_validate_impact_wiring.py`'s `run_agent` monkeypatch)

```python
# agent/tests/test_opus_routing.py  (sketch — follow the two mirrors for exact harness)
# (a) construction: with defaults (mock=False, senior_provider="claude-code"),
#     the built senior_provider is a FallbackProvider whose primary is a
#     ClaudeCodeProvider and whose fallback is the main DeepSeek provider.
# (b) routing: monkeypatch orchestrator.run_agent to capture (role, provider);
#     drive the validate call site and the report block; assert the provider
#     passed for role "validate" and "report" is the senior_provider object
#     (the wrapper), not the bare main provider.
# (c) back-compat: test_senior_none_keeps_deepseek_everywhere — with
#     senior_provider=None (i.e. --senior-provider none or --mock), validate and
#     report receive the main provider and models pick("validate")/pick("report").
# (d) event_log wiring: after run() wiring, senior_provider.event_log is the elog.
```

- [ ] **Step 2: Run to verify they fail** — `python3 -m pytest agent/tests/test_opus_routing.py -q` → FAIL.
- [ ] **Step 3: Implement**
  - `orchestrator.py:2749` — `--senior-provider` `default="claude-code"`.
  - senior_provider construction (~3017-3020): when built, wrap:
    `_primary = _make_provider(args.senior_provider, …)`; `senior_provider = FallbackProvider(_primary, provider, primary_model=args.senior_model, fallback_model=MODEL_MID)`. (Keep the `not args.mock and args.senior_provider != "none"` guard.)
  - In `run()`, after it receives `senior_provider`, add the wiring:
    `if senior_provider is not None and getattr(senior_provider, "event_log", None) is None: senior_provider.event_log = elog` (next to `:1206-1207`).
  - validate call site: pass `provider=(senior_provider or provider)` into `_validate_candidate(...)`.
  - report dispatch (`:2651-2654`): `provider=(senior_provider or provider)`.
  - Do **not** touch `_run_consult` — `_sp = senior_provider or provider` already routes senior to the wrapper.
- [ ] **Step 4: Run to verify** — `python3 -m pytest agent/tests/test_opus_routing.py agent/tests/test_senior_provider.py -q` → PASS.
- [ ] **Step 5: Commit** — `feat(agent): route senior/validate/report to opus with deepseek fallback (default-on)`

---

### Task 3: Strix LLM env auto-alias

**Files:**
- Modify: `agent/config.py` (`load_env`, ~15-34)
- Test: `agent/tests/test_load_env_strix.py` (new)

**Interfaces:**
- Produces: after `load_env()`, if `DEEPSEEK_API_KEY` is in `os.environ` and `STRIX_LLM`/`LLM_API_KEY` are NOT already set, `load_env` sets `os.environ["STRIX_LLM"]="deepseek/deepseek-v4-pro"` and `os.environ["LLM_API_KEY"]=os.environ["DEEPSEEK_API_KEY"]`. Explicit pre-set values are never overridden.

- [ ] **Step 1: Failing tests** — in a `monkeypatch.setenv`/`delenv` + tmp `.env` harness: (a) `DEEPSEEK_API_KEY` set, STRIX unset → both derived; (b) explicit `STRIX_LLM`/`LLM_API_KEY` preset → unchanged; (c) no `DEEPSEEK_API_KEY` → neither set.
- [ ] **Step 2: Run → FAIL.**
- [ ] **Step 3: Implement** the derive block at the end of `load_env` (respect the never-override rule already in `config.py:33`).
- [ ] **Step 4: Run → PASS.**
- [ ] **Step 5: Commit** — `feat(config): auto-derive STRIX_LLM/LLM_API_KEY from DEEPSEEK_API_KEY`

---

### Task 4: Strix subprocess timeout

**Files:**
- Modify: `arsenal/runner.py` (`run_container_agent` ~303-332; the `proc.communicate()` at ~330); `agent/config.py` (add `STRIX_RUN_TIMEOUT`)
- Test: `arsenal/tests/test_runner.py`

**Interfaces:**
- Consumes: `proc` is a `subprocess.Popen` (`runner.py:321`); the existing kill pattern `proc.kill(); proc.wait(timeout=10)` (`:326-328`); `subprocess` imported (`:9`).
- Produces: `run_container_agent(argv, *, env=None, bridge_timeout_s=60.0, run_timeout_s=STRIX_RUN_TIMEOUT)`; on `proc.communicate(timeout=run_timeout_s)` raising `subprocess.TimeoutExpired`, kill the process and return `(124, "", "strix exceeded run timeout <N>s, killed")`.

- [ ] **Step 1: Failing test** — inject a fake Popen (or monkeypatch) whose `communicate(timeout=…)` raises `subprocess.TimeoutExpired`; assert `run_container_agent` returns exit code `124` and a killed-message, and that `kill()` was called. Add `STRIX_RUN_TIMEOUT = 900` to config with a comment.
- [ ] **Step 2: Run → FAIL.**
- [ ] **Step 3: Implement** the `try/except subprocess.TimeoutExpired` around `communicate`, mirroring the bridge-failure kill path.
- [ ] **Step 4: Run** — `python3 -m pytest arsenal/tests/test_runner.py -q` → PASS.
- [ ] **Step 5: Commit** — `fix(arsenal): bound strix container-agent with a run timeout`

---

### Task 5: Strix loopback/eval gate + direct egress

**Files:**
- Modify: `agent/orchestrator.py` (strix_exploit phase ~2593-2624)
- Test: `agent/tests/test_strix_gate.py` (new)

**Interfaces:**
- Consumes: `_is_loopback_target(target)` (`arsenal/runner.py:201`) or `loopback_host_egress(base)` (`targeturl.py:22`); `target_url(apex_host)` (`:2610`); the existing `strix_exploit_skipped` emit shape (`:2606-2607`); `_run_strix_tool` = `run_tool` (`:2609`).
- Produces: before launching strix, compute `_strix_target = target_url(apex_host)` and gate: if NOT a loopback/eval target → `elog.emit("strix_exploit_skipped", phase="strix_exploit", detail={"reason": "real_target_unsealed"})` and skip the launch. If loopback/eval → call `_run_strix_tool("strix", _strix_target, confirm=True, egress="direct", scope_check=…)` (was `egress="proxy"` — direct avoids the known loopback-proxy hang).

- [ ] **Step 1: Failing tests** — monkeypatch `orchestrator._run_strix_tool` to capture kwargs; drive the strix_exploit phase (triaged) with (a) a real target → assert it is NOT called and a `strix_exploit_skipped reason=real_target_unsealed` event is emitted; (b) a loopback target → assert `_run_strix_tool` called once with `egress="direct"`.
- [ ] **Step 2: Run → FAIL.**
- [ ] **Step 3: Implement** the gate + egress switch (choose the loopback signal that matches how the eval/loopback run is detected — `_is_loopback_target(_strix_target)` is base-only and sufficient here; add a one-line comment tying this to the deferred iptables seal).
- [ ] **Step 4: Run → PASS.**
- [ ] **Step 5: Commit** — `fix(agent): gate strix_exploit to loopback/eval + run it direct until egress seal`

---

### Task 6: Config env slots + stale-naming cleanup

**Files:**
- Modify: `.env.example`; `agent/config.py` (`TRIAGE_SONNET_CAP` ~410); `agent/orchestrator.py` (import `:53`, comment `:1366-1369`, use `:1456`)
- Test: existing triage tests are the gate (rename must not change behavior)

**Interfaces:**
- Produces: `.env.example` gains commented `STRIX_LLM=` / `LLM_API_KEY=` lines (noting they auto-derive from `DEEPSEEK_API_KEY`) and a one-line note that opus phases use the logged-in `claude -p` subscription (no key slot). `TRIAGE_SONNET_CAP` → `TRIAGE_PRO_HOST_CAP` (value unchanged = 10), all three references updated; the "sonnet/haiku" comment reworded to "pro tier / flash tier".

- [ ] **Step 1: Rename** `TRIAGE_SONNET_CAP`→`TRIAGE_PRO_HOST_CAP` in `config.py:410` and update `orchestrator.py:53,1366-1369,1456`. Reword the comment. Edit `.env.example`.
- [ ] **Step 2: Run the triage suite** — `python3 -m pytest agent/tests -q -k "triage or make_provider"` → PASS (no behavior change; a leftover `TRIAGE_SONNET_CAP` reference would NameError here).
- [ ] **Step 3: Commit** — `chore(config): document strix/opus env + rename TRIAGE_SONNET_CAP->TRIAGE_PRO_HOST_CAP`

---

## Full-suite gate (after all tasks)

- [ ] `cd amaterasu && python3 -m pytest agent/tests arsenal/tests eval/tests -q` → green. Fix any regression before handoff.
