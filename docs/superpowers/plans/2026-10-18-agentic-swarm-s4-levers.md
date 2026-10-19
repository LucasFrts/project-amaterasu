# Agentic Swarm S4 — Levers (Claude-as-senior, Adversarial verify) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans. Checkbox (`- [ ]`) steps.

**Goal:** Extract more from Claude without losing the cost moat — (Lever 1) route ONLY the senior-consult gate to Opus on demand, bounded by the existing consult budget; (Lever 2) add an adversarial verifier that re-tests each candidate finding to kill false positives before promote.

**Architecture:** Lever 1 injects an optional second provider (`senior_provider`) used only at the isolated senior dispatch (`_run_consult`); DeepSeek stays the per-phase default. Lever 2 adds a deterministic fan-out that, per candidate, runs one short adversarial verify agent (advises only; the 7-Q/finding gate still owns promote). Both degrade to current behavior when disabled.

**Spec:** `docs/superpowers/specs/2026-10-18-agentic-swarm-evolution-design.md` §8, §11c Q4.

## Global Constraints

- DeepSeek stays the default for every phase; Opus only at the senior gate, bounded by `ConsultLedger`/`consult_budget` + situation cache (cache hit spends no budget). (§11c Q4)
- Senior gate prioritizes `reason=blocked` (24/34 of consults historically; transport diagnosis often wrong). (§2)
- Verifier advises only — never promotes; the existing finding gate owns promote. (§8)
- Both levers default OFF / no-op → zero behavior change unless opted in.

## Review Focus

- **Senior routing isolation:** only the senior dispatch switches backend; the continued hunt stays on the default provider. → Task 1 (DONE).
- **Fallback when no senior provider:** senior uses default provider + heavy tier. → Task 1 (DONE).
- **Verifier never promotes:** a verify verdict of "real" does not itself add to confirmed; it only annotates evidence for the gate. → Task 2.
- **Verifier bounded:** at most one verify per candidate, capped at the candidate count. → Task 2.

---

### Task 1: Lever 1 — senior-as-Opus (DONE 2026-10-18)

**Files:**
- Modified: `agent/orchestrator.py` — `_run_consult` gains `senior_provider`/`senior_model`; both call sites thread them; `run()` gains the two params; `_build_parser` adds `--senior-provider {none,claude-code}` + `--senior-model` (default `claude-opus-5-5`); `main()` builds `senior_provider` (non-mock, flag != none) and passes it.
- Test: `agent/tests/test_senior_provider.py`

**Implemented behavior:** at the senior dispatch, `_sp = senior_provider or provider` and `_sm = senior_model if senior_provider else heavy`. The continued hunt stays on `provider`. Bounded by the unchanged `ConsultLedger`. Verified: senior call routes to the injected backend with the Opus model id; continued hunt never hits the senior backend; fallback uses the default provider + heavy tier; flags parse (`--senior-provider none` default).

- [x] All steps complete; `test_senior_provider.py` (2 tests) green; orchestrator mock-run smoke green.

**Watchdog note (follow-up, not blocking):** the senior dispatch runs on the main thread outside the 780s wave-watchdog; its bound today is `run_agent timeout=600` (+ provider inner timeouts). A tighter explicit senior wall timeout (`SENIOR_TIMEOUT`) is a cheap follow-up to add in config and pass as `run_agent(..., timeout=SENIOR_TIMEOUT)`.

---

### Task 2: Lever 2 — adversarial verifier fan-out

**Files:**
- Create: `agent/verify.py` — pure orchestration helper.
- Modify: `agent/orchestrator.py` — after candidates are produced for a host/wave, before the 7-Q gate promotes, run the verifier and attach verdicts as evidence.
- Test: `agent/tests/test_verify.py`

**Interfaces:**
- Produces:
  - `verify_candidates(cands: list[dict], *, verify_fn, max_n: int | None = None) -> list[dict]` — for up to `max_n` (default `len(cands)`) candidates, calls `verify_fn(cand) -> dict` (an adversarial re-test verdict `{"real": bool, "why": str}`) and returns each candidate annotated with `cand["verify"] = verdict`. Deterministic, injectable `verify_fn` (an LLM verify agent in prod, a fake in tests). Never sets `confirmed`.
  - In the orchestrator, `verify_fn` dispatches a short `verifier` agent (reuse the `validate` role/skill at a low turn cap, e.g. `VALIDATE_MAX_TURNS`) that adversarially re-tests the candidate's PoC and returns the verdict; the existing finding/7-Q gate reads `cand["verify"]` as additional evidence but still owns the promote decision.

- [ ] **Step 1: Write failing test** — `verify_candidates` annotates each candidate with its verdict, caps at `max_n`, and never mutates `confirmed`:

```python
# agent/tests/test_verify.py
from amaterasu.agent.verify import verify_candidates

def test_annotates_and_caps():
    cands = [{"id": i} for i in range(5)]
    seen = []
    def vf(c):
        seen.append(c["id"]); return {"real": c["id"] % 2 == 0, "why": "x"}
    out = verify_candidates(cands, verify_fn=vf, max_n=3)
    assert len(seen) == 3
    assert out[0]["verify"]["real"] is True
    assert all("confirmed" not in c for c in out)
```

- [ ] **Step 2: Run to verify fail.** `python3 -m pytest agent/tests/test_verify.py -q` → FAIL (module missing).
- [ ] **Step 3: Implement `agent/verify.py`** — the pure annotator above; no I/O, no LLM inside.
- [ ] **Step 4: Run to verify pass.**
- [ ] **Step 5: Wire into orchestrator** — build `verify_fn` from a short `validate`-role dispatch (behind a `--verify {on,off}` flag, default off initially); attach verdicts before the gate. Add a focused orchestrator test that a rejected-looking candidate carries a `verify` annotation.
- [ ] **Step 6: Commit** (`agent/verify.py`, test, orchestrator wiring).

---

## Notes for the executor

- Task 1 is DONE and committed. Task 2 is the remaining lever.
- Lever 2's `verify_fn` prod wiring reuses the existing `validate` role + `VALIDATE_MAX_TURNS` cap (already lowered to 15 on main per the validate-turn-cap fix) so it stays cheap.
- Keep verify OFF by default until a mock-run test proves it attaches verdicts without changing promote counts vs. the current gate.
