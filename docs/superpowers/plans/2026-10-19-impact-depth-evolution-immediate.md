# Impact-Depth Evolution — Immediate Slice Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Ship the dependency-free slice of the four-workstream evolution — telemetry-truth for surface producers (A′), ollama local-tier correctness (B minus the cross-terminal embedder/hybrid-default), and the write-up-fallback skeleton (C minus orchestrator wiring) — entirely in files no other terminal is editing.

**Architecture:** Three independent, self-contained changes. A′ fixes the eval health-report grading so a bundle-mined SPA run isn't mislabelled "never reached". B hardens `agent/ollama_provider.py` so a local-tier outage is detectable (a reusable health check), loud (a `provider_health` event on sustained local death), and honest (full-local single-model is logged, not silently swallowed). C adds a pure `agent/writeup_fallback.py` module (per-lead failure tally + a cap-bounded METHODOLOGY-block builder that degrades to a no-op until the arsenal RAG source lands) with NO hunt-loop wiring yet.

**Tech Stack:** Python 3, pytest, the repo's `EventLog` telemetry (`agent/telemetry.py`), existing fake-injection test patterns.

**Spec:** `docs/superpowers/specs/2026-10-19-impact-depth-evolution-design.md`

## Global Constraints

- **Stay out of contested files.** Do NOT touch `agent/orchestrator.py` (1c owns the hunt region ~1483/~2015 and `_run_consult` ~1740/1829; the whole file is mid-merge), `agent/config.PHASES`, `_make_provider`'s call site, or `agent/endpoint_matrix.py`'s exports. This slice touches only `eval/health_report.py`, `agent/ollama_provider.py`, a new `agent/writeup_fallback.py`, and `agent/config.py` (new constants only, appended — not the PHASES list).
- **Deterministic-first, injectable deps** — every new unit takes its collaborators (event log, rag_fn, post_fn, clock) as parameters so tests stay offline and `--mock` stays honest. No new network in a unit test.
- **7-Q gate stays the sole promoter** — nothing in this slice confirms or promotes a finding.
- **Deferred (NOT in this plan, separate plans once unblocked):** B's hybrid-default flip + shared-embedder (needs all-five-terminal agreement), B's mechanical-micro-step expansion (follows once local loads), C's hunt-loop wiring + `rag_search(source="arsenal")` pull (needs the swarm merge), all of D (needs the battery on main + db co-design).

## Review Focus

- **Ollama daemon up but model unloadable (the live CUDA-OOM 500):** `local_health_check` must return `ok=False` with the error, never raise or hang. → Task 2 test `test_health_check_reports_500_not_raises`.
- **`event_log` is None (provider constructed without telemetry):** the sustained-death emit must no-op, not crash. → Task 3 test `test_no_event_log_is_silent`.
- **Broadened health-report predicate over-crediting:** a run with NO surface at all (no seed_surface event, no fingerprint endpoints/sourcemaps) must still grade the producers SKIPPED, not FIRED. → Task 1 test `test_no_surface_still_skipped`.
- **Oversized RAG write-up:** `build_methodology_block` must stay under `TOOL_OBS_CAP_BYTES` even when the pulled write-up is huge (truncate). → Task 5 test `test_methodology_block_respects_cap`.
- **Per-lead tally semantics on a mixed history:** a lead that produced a candidate once then stalled must not be treated the same as one that never produced — only the configured consecutive-failure run triggers injection. → Task 5 test `test_tally_resets_on_progress`.

---

### Task 1: A′ — health-report telemetry-truth for seed-mined surface

**Files:**
- Modify: `eval/health_report.py` (the `js_api_miner` spec :131-135 and `endpoint_matrix` spec :136-140 `requires_event` predicates)
- Test: `eval/tests/test_health_report.py`

**Interfaces:**
- Consumes: existing `_named(name)` (:21), the `Spec.requires_event` mechanism (:42-63), the `grade()` branch order (:194-216).
- Produces: nothing importable; changes grading behavior only.

**Context for the implementer:** On main, `js_api_miner`/`endpoint_matrix` emit their own-name subsystem event only from the static-fingerprint branch (`orchestrator.py:1040/:1069`), which is empty for an SPA. The functional mining still happens via the pre-run catalog seed and surfaces as `crawl/source=seed_surface` with `leads=N` (`orchestrator.py:935`). So a real run that mined 120 leads is graded "the run never reached it". The fix: a producer also counts as reached when a `crawl`/`seed_surface` subsystem event carries `leads > 0`. Keep the original static-fingerprint predicate as the other half of the OR, so nothing that genuinely fired loses its grade.

- [ ] **Step 1: Write the failing tests**

```python
# eval/tests/test_health_report.py
def test_seed_surface_marks_producers_reached():
    # SPA run: fingerprint fired but static endpoints/sourcemaps are 0;
    # surface came from the catalog seed, logged as crawl/seed_surface.
    events = [_sub("fingerprint", endpoints=0, sourcemaps=0),
              _sub("crawl", phase="recon", source="seed_surface", leads=120),
              _sub("js_api_miner", sourcemaps=0, leads=0),      # own-name but empty
              _sub("endpoint_matrix", endpoints=0, leads=0)]
    g = grade(events, cfg={"crawl": True})
    assert g["js_api_miner"]["status"] == "FIRED"
    assert g["endpoint_matrix"]["status"] == "FIRED"

def test_no_surface_still_skipped():
    # No seed_surface, no static endpoints/sourcemaps -> genuinely not reached.
    g = grade([_sub("fingerprint", endpoints=0, sourcemaps=0)], cfg={"crawl": True})
    assert g["js_api_miner"]["status"] == "SKIPPED"
    assert g["endpoint_matrix"]["status"] == "SKIPPED"
```

(If `grade`'s signature in this file is `grade(events)` without `cfg`, use the file's existing call convention — mirror a current test that passes cfg; `test_health_report.py` already calls `grade(...)` both ways.)

- [ ] **Step 2: Run to verify they fail**

Run: `cd amaterasu && python3 -m pytest eval/tests/test_health_report.py -k "seed_surface or no_surface_still" -v`
Expected: `test_seed_surface_marks_producers_reached` FAILS (producers graded SKIPPED); `test_no_surface_still_skipped` PASSES already.

- [ ] **Step 3: Broaden the two predicates**

In `eval/health_report.py`, change the `requires_event` lambda of both the `js_api_miner` and `endpoint_matrix` specs to accept EITHER the original static-fingerprint signal OR a seed-mined surface signal. Add a module-level helper:

```python
def _seed_surface_reached(ev):
    return (_named("crawl")(ev)
            and (ev.get("detail") or {}).get("source") == "seed_surface"
            and (ev.get("detail") or {}).get("leads", 0) > 0)
```

and OR it into each predicate (keep the existing `(ev.get("detail") or {}).get("sourcemaps"/"endpoints",0) > 0` term). Add a one-line comment that seed-mined SPA surface is the functional output of these producers logged under the crawl name.

- [ ] **Step 4: Run to verify both pass**

Run: `cd amaterasu && python3 -m pytest eval/tests/test_health_report.py -v`
Expected: PASS (all, including the two above and the pre-existing suite).

- [ ] **Step 5: Commit**

```bash
git add eval/health_report.py eval/tests/test_health_report.py
git commit -m "fix(eval): credit seed-mined SPA surface to js_api_miner/endpoint_matrix health"
```

---

### Task 2: B — reusable local-tier health check

**Files:**
- Modify: `agent/ollama_provider.py` (add a module-level `local_health_check`)
- Test: `agent/tests/test_ollama_provider.py`

**Interfaces:**
- Consumes: the existing `post_fn` injection shape used by `_OllamaCaller` and the `_FakePost`/`_msg` helpers in `test_ollama_provider.py:10-33`.
- Produces: `local_health_check(*, base_url: str, model: str, post_fn=None, timeout: int = 10) -> dict` returning `{"ok": bool, "served": "ollama"|None, "secs": float, "error": str|None, "model": str}`. Later used as a preflight/diagnostic and by the committed integration test.

- [ ] **Step 1: Write the failing tests**

```python
# agent/tests/test_ollama_provider.py
def test_health_check_ok_when_model_answers():
    post = _FakePost([_msg(content="PONG")])
    r = local_health_check(base_url="http://x:11434/v1", model="qwen3.5:2b", post_fn=post)
    assert r["ok"] is True and r["served"] == "ollama" and r["error"] is None

def test_health_check_reports_500_not_raises():
    post = _FakePost(raise_exc=RuntimeError("HTTPError 500: out of memory"))
    r = local_health_check(base_url="http://x:11434/v1", model="qwen3.5:2b", post_fn=post)
    assert r["ok"] is False and r["served"] is None and "out of memory" in r["error"]
```

- [ ] **Step 2: Run to verify they fail**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_ollama_provider.py -k health_check -v`
Expected: FAIL with "local_health_check not defined".

- [ ] **Step 3: Implement `local_health_check`**

Add to `agent/ollama_provider.py`. Send one tiny fixed prompt through the same `/api/chat` path a provider uses (reuse `_default_post` when `post_fn is None`, the `_chat_url` base-strip, and the `think:false` body); time it; return the dict. Any exception or empty/whitespace response → `ok=False` with the exception text (or `"empty response"`) in `error`. Never raise.

- [ ] **Step 4: Run to verify they pass**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_ollama_provider.py -k health_check -v`
Expected: PASS.

- [ ] **Step 5: Add the committed, env-gated live integration test**

```python
# agent/tests/test_ollama_live_health.py  (new)
import os, pytest
from amaterasu.agent.ollama_provider import local_health_check
from amaterasu.agent.config import OLLAMA_BASE_URL, OLLAMA_MODEL

@pytest.mark.skipif(not os.environ.get("AMATERASU_OLLAMA_LIVE"),
                    reason="set AMATERASU_OLLAMA_LIVE=1 to probe the real local model")
def test_local_model_serves_in_flow():
    r = local_health_check(base_url=OLLAMA_BASE_URL, model=OLLAMA_MODEL, timeout=60)
    # Diagnostic, not a gate: on a GPU-starved box this legitimately reports ok=False.
    assert set(r) >= {"ok", "served", "secs", "error", "model"}
    print("LOCAL HEALTH:", r)
```

- [ ] **Step 6: Run to confirm it SKIPs by default (green everywhere)**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_ollama_live_health.py -v`
Expected: SKIPPED (no `AMATERASU_OLLAMA_LIVE`). It never reds CI.

- [ ] **Step 7: Commit**

```bash
git add agent/ollama_provider.py agent/tests/test_ollama_provider.py agent/tests/test_ollama_live_health.py
git commit -m "feat(agent): reusable local-tier health check + env-gated live probe"
```

---

### Task 3: B — loud signal on sustained local-tier death

**Files:**
- Modify: `agent/ollama_provider.py` (`HybridProvider`: track consecutive local failures, emit a `provider_health` event past a threshold)
- Modify: `agent/config.py` (append `LOCAL_DEAD_CONSECUTIVE_CAP`)
- Test: `agent/tests/test_hybrid_fallback_telemetry.py`

**Interfaces:**
- Consumes: existing `HybridProvider._record(served, reason)` (:190-199), `self._event_log`, and the test's `_Elog`/`_FakeDeepSeek`/`_hybrid`/`_subsystems` helpers.
- Produces: a `provider_health` subsystem event `{"name":"provider_health","local_dead":True,"consecutive":N,"model":...}` emitted the first time local has failed `LOCAL_DEAD_CONSECUTIVE_CAP` cheap-calls in a row; the streak resets on any local success.

**Context:** today `_record` logs `provider_hybrid served=…` per call but nothing aggregates it, so a run whose local tier is 100% dead looks identical to a healthy one unless you post-process the trace. Add a consecutive-failure counter on the instance; when it crosses the cap, emit one loud `provider_health` event (once per crossing).

- [ ] **Step 1: Write the failing tests**

```python
# agent/tests/test_hybrid_fallback_telemetry.py
def test_sustained_local_death_emits_provider_health():
    elog = _Elog(); p, ds = _hybrid(elog, ollama_result=RuntimeError("500 oom"))
    for _ in range(LOCAL_DEAD_CONSECUTIVE_CAP):
        p.complete("x", model=MODEL_CHEAP)
    names = [s["name"] for s in _subsystems(elog)]
    assert "provider_health" in names
    ph = next(s for s in _subsystems(elog) if s["name"] == "provider_health")
    assert ph["local_dead"] is True and ph["consecutive"] >= LOCAL_DEAD_CONSECUTIVE_CAP

def test_local_success_resets_streak_no_health_alarm():
    elog = _Elog(); p, ds = _hybrid(elog, ollama_result="ok-answer")
    for _ in range(LOCAL_DEAD_CONSECUTIVE_CAP + 2):
        p.complete("x", model=MODEL_CHEAP)
    assert "provider_health" not in [s["name"] for s in _subsystems(elog)]

def test_no_event_log_is_silent():
    p, ds = _hybrid(None, ollama_result=RuntimeError("500 oom"))
    for _ in range(LOCAL_DEAD_CONSECUTIVE_CAP + 1):
        p.complete("x", model=MODEL_CHEAP)   # must not raise
```

(If `_hybrid` doesn't yet accept an exception as `ollama_result`, extend it to monkeypatch `p._complete_ollama` to raise — mirror the existing empty/exception handling it already fakes.)

- [ ] **Step 2: Run to verify they fail**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_hybrid_fallback_telemetry.py -k "sustained or resets or no_event_log" -v`
Expected: FAIL (`provider_health` never emitted; `LOCAL_DEAD_CONSECUTIVE_CAP` import error).

- [ ] **Step 3: Implement**

Append `LOCAL_DEAD_CONSECUTIVE_CAP = 3` to `agent/config.py` (with a one-line comment). In `HybridProvider`: add `self._local_dead_streak = 0` and `self._local_health_warned = False` in `__init__` (or lazily). In `complete`, on the ollama-success path reset the streak (and `_local_health_warned=False`); on any cheap-model fallback (`reason in {"empty","exception"}`) increment the streak and, when it first reaches `LOCAL_DEAD_CONSECUTIVE_CAP` and not yet warned, emit via the existing event-log guard pattern: `log.subsystem("provider_health", local_dead=True, consecutive=self._local_dead_streak, model=self._ollama_model)` inside `try/except Exception: pass`. Non-cheap (`reason=="tier"`) calls do not touch the streak.

- [ ] **Step 4: Run to verify they pass**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_hybrid_fallback_telemetry.py -v`
Expected: PASS (new + existing).

- [ ] **Step 5: Commit**

```bash
git add agent/ollama_provider.py agent/config.py agent/tests/test_hybrid_fallback_telemetry.py
git commit -m "feat(agent): emit provider_health alarm on sustained local-tier death"
```

---

### Task 4: B — OllamaProvider single-model honesty

**Files:**
- Modify: `agent/ollama_provider.py` (`OllamaProvider.complete`: log once when it ignores a requested phase model)
- Test: `agent/tests/test_ollama_provider.py`

**Interfaces:**
- Consumes: `OllamaProvider.complete(prompt, *, model, …)` (:223), `self._ollama_model`, `self._event_log`.
- Produces: a one-shot `provider_local_singlemodel` subsystem event `{"name":"provider_local_singlemodel","requested":<model>,"served":<ollama_model>}` the first time `complete` is called with `model != self._ollama_model`.

**Context:** `OllamaProvider` always serves `self._ollama_model` regardless of the phase policy model (`orchestrator.py:1268-1278`). Config has exactly one local model, so this is intended — but it is currently a silent swallow. Make it explicit: log it once (not per call) so a reader sees "full-local is single-model by design", not a dropped routing decision.

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_ollama_provider.py
def test_ollama_logs_single_model_once_when_phase_model_differs():
    elog = _Elog()
    post = _FakePost([_msg(content="A"), _msg(content="B")])
    ds = _deepseek()
    p = OllamaProvider(ds, base_url="http://x:11434/v1", model="qwen3.5:2b",
                       post_fn=post, event_log=elog)
    p.complete("t", model="deepseek-v4-pro", max_turns=5, timeout=30)
    p.complete("t", model="deepseek-v4-flash", max_turns=5, timeout=30)
    singles = [s for s in _subsystems(elog) if s["name"] == "provider_local_singlemodel"]
    assert len(singles) == 1 and singles[0]["served"] == "qwen3.5:2b"
```

(Reuse the `_Elog`/`_subsystems` helpers; if they live only in `test_hybrid_fallback_telemetry.py`, import or lift them into a shared `agent/tests/_telemetry_fakes.py` as part of this task — a small helper move is in-scope.)

- [ ] **Step 2: Run to verify it fails**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_ollama_provider.py -k single_model -v`
Expected: FAIL (event never emitted).

- [ ] **Step 3: Implement**

In `OllamaProvider.__init__` set `self._singlemodel_logged = False`. In `complete`, before delegating to `_complete_ollama`, if `model != self._ollama_model and not self._singlemodel_logged and self._event_log is not None`: emit `provider_local_singlemodel` (guarded `try/except`), set the flag. Behavior otherwise unchanged (still serves `self._ollama_model`).

- [ ] **Step 4: Run to verify it passes**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_ollama_provider.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add agent/ollama_provider.py agent/tests/test_ollama_provider.py
git commit -m "feat(agent): OllamaProvider logs single-model routing once (no silent swallow)"
```

---

### Task 5: C — write-up-fallback skeleton (tally + cap-bounded block builder)

**Files:**
- Create: `agent/writeup_fallback.py`
- Modify: `agent/config.py` (append `WRITEUP_FALLBACK_CAP`)
- Test: `agent/tests/test_writeup_fallback.py` (new)

**Interfaces:**
- Consumes: `TOOL_OBS_CAP_BYTES` from `agent/config.py` (the token-economy #3 cap; import it — do not redefine). The `rag_fn` is injected (no RAG dependency in unit tests), shaped `rag_fn(query: str, *, source: str, k: int) -> list[dict]` returning hits with a `"text"` field — matching `rag_search`'s result shape.
- Produces:
  - `class LeadFailureTally: record(lead_key: str, *, failed: bool) -> None; failures(lead_key) -> int; should_inject(lead_key) -> bool` (fires at `WRITEUP_FALLBACK_CAP` consecutive failures; any `failed=False` resets that lead's streak).
  - `build_methodology_block(vuln_class: str, *, rag_fn=None, cap: int = TOOL_OBS_CAP_BYTES) -> str` — `""` when `rag_fn is None` or it yields no arsenal hit (no-op degrade until the swarm's `source="arsenal"` lands); otherwise a `METHODOLOGY (from a confirmed write-up): …` block truncated to `cap` bytes, ready to pass as `_hunt_body(..., briefing=…)`.
- **NOT wired** into `_hunt_one_lead`/the hunt loop in this slice — that wiring is deferred to the post-swarm-merge plan. This task delivers the tested unit only.

**Context:** This is the "transition to write-up-assisted when autonomous hunting fails repeatedly" piece, built as a pure unit so it ships without touching 1c's hunt region or waiting on the arsenal RAG source. The trigger is a per-lead consecutive-failure tally — deliberately distinct from the global empty-reply spin counter `_next_no_progress`/`NO_PROGRESS_CAP` (`orchestrator.py:510`, resets on any run-wide activity), which cannot tell that one lead failed repeatedly.

- [ ] **Step 1: Write the failing tests**

```python
# agent/tests/test_writeup_fallback.py
from amaterasu.agent.writeup_fallback import LeadFailureTally, build_methodology_block
from amaterasu.agent.config import WRITEUP_FALLBACK_CAP, TOOL_OBS_CAP_BYTES

def test_tally_fires_after_cap_consecutive_failures():
    t = LeadFailureTally()
    for _ in range(WRITEUP_FALLBACK_CAP - 1):
        t.record("lead-1", failed=True)
    assert t.should_inject("lead-1") is False
    t.record("lead-1", failed=True)
    assert t.should_inject("lead-1") is True

def test_tally_resets_on_progress():
    t = LeadFailureTally()
    for _ in range(WRITEUP_FALLBACK_CAP):
        t.record("lead-1", failed=True)
    t.record("lead-1", failed=False)         # a candidate/progress lap
    assert t.should_inject("lead-1") is False

def test_methodology_block_noop_without_rag():
    assert build_methodology_block("xss", rag_fn=None) == ""

def test_methodology_block_respects_cap():
    huge = [{"text": "X" * 50000}]
    block = build_methodology_block("sqli", rag_fn=lambda q, *, source, k: huge)
    assert "METHODOLOGY" in block and len(block.encode()) <= TOOL_OBS_CAP_BYTES
```

- [ ] **Step 2: Run to verify they fail**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_writeup_fallback.py -v`
Expected: FAIL (module/const not defined).

- [ ] **Step 3: Implement the module + config const**

Append `WRITEUP_FALLBACK_CAP = 3` to `agent/config.py` (one-line comment: per-lead consecutive-failure threshold for write-up injection; distinct from `NO_PROGRESS_CAP`). Create `agent/writeup_fallback.py` with the two interfaces above. `LeadFailureTally` holds a `dict[str,int]`; `record(failed=True)` increments, `failed=False` sets 0; `should_inject` is `count >= WRITEUP_FALLBACK_CAP`. `build_methodology_block` calls `rag_fn(f"methodology to exploit {vuln_class}", source="arsenal", k=3)`, joins hit `text` fields under a `"METHODOLOGY (from a confirmed write-up): "` header, truncates the UTF-8 encoding to `cap` bytes (decode with `errors="ignore"`); returns `""` on `None`/empty/exception.

- [ ] **Step 4: Run to verify they pass**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_writeup_fallback.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add agent/writeup_fallback.py agent/config.py agent/tests/test_writeup_fallback.py
git commit -m "feat(agent): write-up fallback skeleton (per-lead tally + cap-bounded block)"
```

---

## Full-suite gate (after all tasks)

- [ ] Run `cd amaterasu && python3 -m pytest agent/tests eval/tests -q` and confirm green (the new env-gated live test SKIPs). Fix any regression before handing off for review.
