# Plan: DeepSeek 402 hard-abort (BUG#2 from the 402-invalid run)

## Problem

The 402-fail-loud guard (`85f345c`) fails loud in **telemetry** (a `limit_hit{fatal}`
+ `provider_health{status:fatal}` alarm) but **not in control flow**:
`DeepSeekProvider.complete_ex` catches the fatal `LimitHit`, emits the alarm, and
returns `""` — identical to a soft turn-cap. So a drained-balance account:
1. **Wastes** ~20 slow API round-trips (each 402s, then returns `""`), one per
   lead/phase, burning wall-clock and a container slot.
2. Produces a **misleading scorecard** — the run completes and reports
   `confirmed=0` / low impact-rate as if it were a real result. (2026-10-20 recurrence,
   see memory `project_juiceshop_402_invalid_run`.)

Root cause: `fatal` drives only alarm emission; nothing consumes it to stop work.

## Fix — two in-grain halves

### Half A — provider latch (stops the waste)
`DeepSeekProvider` latches `self._fatal = <reason>` the first time `complete_ex`
catches a fatal `LimitHit`. On entry, `complete_ex` checks the latch: if set, return
`("", None)` immediately — **no API call**. Observable behavior to every caller is
unchanged (still `""` → deterministic degrade), just fast and free. One fatal
`limit_hit`/`provider_health` alarm is emitted (on the first hit); subsequent calls
are silent no-ops. Safe, mirrors the HybridProvider local-tier circuit-breaker idea.

### Half B — eval honesty-invariant (kills the bogus scorecard)
New `assert_llm_engaged(events)` in the eval harness, called in `run_benchmark`
right after `assert_source_provenance`. Raises `RuntimeError` if the events contain
a fatal `limit_hit` (reason `insufficient_balance`/`auth`) — *"fail-loud before
scoring so a drained-balance baseline never produces a number"*, exactly the
established pattern. A fatal-402 run then raises loudly instead of writing a
`confirmed=0` scorecard.

## Non-goals / deferred
- Orchestrator aborting remaining phases mid-run in the **autonomous** (non-eval)
  path. Half A already makes remaining phases cheap no-ops (instant `""`), so the
  only residual cost is a few empty deterministic phases + the alarm already fires.
  A phase-boundary abort couples the orchestrator to provider internals and must
  handle Hybrid/Fallback wrapping — out of scope for this fix, note it.

## TDD slices
1. **A**: `test_fatal_latches_and_short_circuits` — after a create_fn that raises a
   fatal LimitHit, a second `complete_ex` makes NO client call and returns `("", None)`.
   A soft (non-fatal) LimitHit does NOT latch.
2. **B**: `test_assert_llm_engaged_raises_on_fatal_limit_hit` + passes clean when no
   fatal event. Wire into `run_benchmark` after provenance; offline wiring test green.

## Review → merge
Full suite green → request review → ff-only merge to main via ff/amaterasu worktree.
Time the merge AFTER amaterasu-17's live payoff run frees :3000 if it touches the
run_eval hot path during that run (Half B edits run_benchmark).
