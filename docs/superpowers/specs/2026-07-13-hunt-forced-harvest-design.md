# Hunt forced-harvest — design

**Date:** 2026-07-13
**Status:** approved-for-planning
**Context:** sub-project #2 (hunt depth). See memory `project_hunt_depth_target_addressing`.

## Problem

On the Juice Shop benchmark the hunt agent reaches real proof (SQL injection
dumping the DB schema, sensitive `.bak`/`.kdbx` files) but the finding pipeline
records **zero candidates** — every hunt caps `no_progress`. The measured impact
(6–8%) is the oracle detecting Juice Shop's solved-state as a *side effect of
probing*, not the agent returning findings.

### Root cause (deterministic)

`agent/deepseek/agent_loop.py::run_loop` returns model content **only** on a turn
with no tool calls. A hunter that keeps probing/exploiting until the turn cap
makes a tool call every turn, so the loop hits `max_turns` and returns the dead
`last_text` — initialised to `""` and never reassigned. The entire session's work
is discarded → `extract_json("")` → no candidate → 0 findings. This is why the
committed return-early prompt (3f3d819) could not close the gap: DeepSeek-flash
does not reliably stop tool-calling to emit a final answer, and when it doesn't,
everything is thrown away.

## Approach — forced harvest turn (chosen)

When the loop exhausts its budget while still tool-calling, make ONE final call
with tools disabled that forces the model to emit its findings as JSON from what
it already observed. Deterministic trigger (budget exhaustion); the single LLM
call does only the formatting/selection judgment. Fits the design philosophy
(deterministic where possible; LLM only for genuine judgment).

Alternatives rejected:
- *Track `last_text`* (return last content on exhaustion): the last turn is
  usually mid-exploration prose, not a JSON candidate → low parse/promote rate.
- *Deterministic signal-mining* (scan tool results for per-class success
  markers): most deterministic but needs brittle per-class detectors; larger
  surface. Reconsider later as a robustness add-on, not the primary fix.

## Components

### 1. `agent_loop.run_loop` — harvest on exhaustion
- New optional param `harvest_fn=None` (a `create_fn`-shaped callable that makes a
  no-tools model call).
- Module constant `HARVEST_PROMPT`: "Turn budget reached. Do NOT call any more
  tools. Based ONLY on what you already observed this session, output your
  CONFIRMED findings as a JSON array now — each with vuln_class, url, poc,
  proof_note, request, response. If nothing was confirmed, output []."
- On loop exhaustion (`for` completes without an early `return`): if `harvest_fn`
  is set, append `{"role": "user", "content": HARVEST_PROMPT}`, call
  `harvest_fn(messages)`, push its usage to `usage_sink` and a thought entry to
  `thoughts_sink` (telemetry stays honest — the harvest call is a real LLM call),
  and return its `content or ""`. If `harvest_fn` is None, return `last_text`
  (unchanged back-compat).
- The natural no-tool-call finish path (early `return msg.content`) is unchanged.

### 2. `provider.complete` — wire the harvest call
- Build `harvest_fn = self._make_create_fn(model, [], thinking)` (empty tools list
  ⇒ the API returns a text answer, no tool calls).
- Pass `harvest_fn=harvest_fn` to `run_loop`.
- The harvest call's usage flows through the same `usage_sink`, so
  `_emit_llm_call` cost/`num_turns` already account for it.

## Data flow

```
run_loop laps (tool calls) … budget exhausted
  └─ append HARVEST_PROMPT → harvest_fn(messages)  [tools off → text]
       └─ "[{vuln_class, url, poc, proof_note, request, response}]"
            └─ caller extract_json → candidates → evidence gate → validate → promote
```
No change downstream: the harvested JSON flows through the existing
candidate → `evidence_mod.gate` → `_validate_candidate` path.

## Error handling
- Harvest call raises `LimitHit` → propagates to `provider.complete`'s existing
  `except LimitHit` → returns `""` (unchanged failure semantics).
- Harvest returns non-JSON / `[]` → existing `extract_json` yields no candidate →
  hunt records no finding (same as today, but now only when there genuinely was
  nothing to harvest).

## Testing (TDD)
- `run_loop` returns the harvest JSON when `create_fn` never stops tool-calling and
  `harvest_fn` returns a candidate array (asserts NOT `""`).
- `run_loop` without `harvest_fn` still returns `""` on exhaustion (back-compat).
- Harvest is NOT invoked when the model finishes naturally with a no-tool-call
  turn (early return path unaffected).
- `usage_sink`/`thoughts_sink` receive the harvest call (telemetry honesty).
- Provider wiring: `complete` passes a tools-off `harvest_fn` (fake client asserts
  the final call carries `tools=[]`).

## Out of scope (future levers)
- Run-to-run class-selection variance; seeding the reliable SQLi-login win into the
  worklist so the easy exploit is attempted every run.
- Raising `HUNT_LAP_MAX_TURNS` for hard classes (measure harvest impact first).
- Deterministic signal-mining as a harvest fallback.

## Success criterion
Re-run the Juice Shop eval: the hunt emits ≥1 structured candidate through the
evidence gate (findings/evidence events > 0), converting demonstrated exploits
(SQLi schema dump) into a promoted finding rather than an oracle side-effect.
