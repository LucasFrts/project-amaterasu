# Hybrid-default + Ollama circuit-breaker — Design

**Date:** 2026-10-19
**Status:** approved in substance (direction settled across the tiering rounds; this
writes it down as the authority the plan argues from)

## Intent / Why

amaterasu's effective default should be the **3-way hybrid** the operator already
tuned: ollama (free, local, mechanical tier) → deepseek (bulk + judgment) → claude/opus
(low-volume judgment, via `--senior-provider`, already default-on). Today the autonomous
CLI still defaults to `--provider deepseek`, so the local mechanical tier we built and
measured (qwen3.5:2b on the CHEAP tier) **never runs unless the operator remembers to
pass `--provider hybrid`**. That is the gap: "não faz sentido ajustar para ter melhor
performance mecânica com o ollama em etapas e não usar isso."

The second half of the operator's instruction is the safety rail:
"se não der bom no ollama cai do determinístico como era antes nestas fases do ollama
instável." A hybrid run against an unstable/OOM'd local model must degrade cleanly to the
stable path (deepseek) and **stay there** for the rest of the run — not keep paying the
local-probe tax on every cheap call for a model that is clearly dead this run.

## Goals

1. **Flip the default** — `--provider` defaults to `hybrid`, so a bare
   `python3 -m amaterasu.agent.orchestrator <apex> --scope <dir>` run uses the 3-way
   hybrid (ollama CHEAP tier → deepseek → opus-senior).
2. **Circuit-breaker** — once the local tier has failed `LOCAL_DEAD_CONSECUTIVE_CAP`
   consecutive cheap-tier calls, HybridProvider **latches local OFF for the rest of the
   run** and routes every subsequent call straight to deepseek (the pre-ollama
   deterministic path), emitting a run-visible latch event. A later success cannot occur
   because no further local attempt is made — the latch is intentionally sticky per run.
3. **Hold the eval baseline** — the global default flip must not silently move the Juice
   Shop benchmark. `eval/run_eval.py` pins `--provider deepseek` as its own default so
   eval comparability across SHAs is unchanged unless an arm explicitly opts into hybrid.

## Non-goals

- **No new CHEAP-tier phase assignments.** "Mechanical-step expansion" here means the
  existing CHEAP-tier steps (triage cheap hosts, report, hunt no-signal/root — see
  `config.PHASE_MODELS` / `model_for`) now actually run on ollama because hybrid is the
  default. We do NOT move any currently-deepseek judgment step down to CHEAP — that would
  trade measured quality for tokens, and the operator's own rail ("cai do determinístico")
  says the local tier is the risky one, not a thing to widen.
- **No ollama shared-embedder / CUDA-OOM infra fix.** The root-cause VRAM contention
  (4 peer embedders starve the GPU) is real but is a GPU-infra change needing live
  hardware to verify; it stays in the deferred ollama follow-up. The circuit-breaker is
  the provider-level mitigation that makes an OOM'd local model cheap to tolerate in the
  meantime.
- **No change to `--senior-provider`** (opus default-on + deepseek fallback) — shipped in
  the tiering branch.

## Anti-goals (would make this a failure even if it "works")

- A hybrid run with a dead local model must never be **slower or more expensive** than the
  old deepseek default once the breaker trips. If latching off doesn't stop the per-call
  local-probe tax, the feature failed.
- The flip must not make `--mock` touch a network or change its fakes.
- The flip must not break a box with no ollama installed: absent local → fail fast →
  deepseek, exactly as `--provider hybrid` does today.

## Constraints

- Deterministic-code-first philosophy stands: this adds no LLM phase; it changes provider
  selection and one provider's fallback state machine.
- All deps stay injectable; `--mock` and tests stay offline and deterministic.
- `OLLAMA_API_TIMEOUT` (60s) + deepseek fallback (120s) worst-case per-call bound is
  unchanged for calls that still attempt local; a latched-off run skips the 60s entirely.

## The how (decided)

### Default flip
- `config.DEFAULT_PROVIDER` → `"hybrid"`.
- orchestrator `--provider` argparse `default="hybrid"` (choices unchanged).
- Help text + `.env.example` + `CLAUDE.md` provider note updated to say hybrid is the
  default and what the three tiers are.

### Circuit-breaker (HybridProvider)
- New instance flag `self._local_latched_off = False`.
- In `complete()`: the local attempt is guarded by `model == MODEL_CHEAP and not
  self._local_latched_off`. When a latched-off provider gets a CHEAP call it records a
  `served="deepseek", reason="latched_off"` and goes straight to deepseek — no probe.
- The existing streak increment stays. When the streak **first reaches**
  `LOCAL_DEAD_CONSECUTIVE_CAP`, in addition to the existing one-shot health alarm, set
  `self._local_latched_off = True` and emit a one-shot `subsystem("provider_hybrid_latch",
  local_dead=True, consecutive=…, model=…)` event so the trace shows the exact call the
  run gave up on local.
- A local success resets the streak and `_local_health_warned` as today; it cannot
  un-latch (no local attempt is made once latched), which is the intended "stay on the
  stable path for the rest of the run" behavior.

### Eval baseline pin
- `eval/run_eval.py` `--provider` argparse `default="deepseek"` (was `None`). The
  `if provider: argv += ["--provider", provider]` wiring already forwards it; changing the
  default from None→"deepseek" means eval always pins deepseek explicitly instead of
  inheriting the orchestrator default (which is now hybrid). An arm wanting hybrid passes
  `--provider hybrid` to run_eval explicitly.

## What's left to the builder

- Exact test file placement under `agent/tests/` and `eval/tests/` following existing
  conventions.
- Event field naming consistency with sibling `subsystem(...)` calls.
- Whether the latch event reuses `_emit_provider_health` or is a sibling method — builder's
  call; both are one-shot swallowed-telemetry emitters.
