# Triage cost fix + AI reasoning visibility

Date: 2026-07-02
Status: approved (brainstorm), pending implementation plan

## Problem

Investigated why the tiktok.com run "looked stuck"/incorrect after
`recon -> fingerprint -> triage -> hunt`. Two distinct issues found:

### A. Triage is not "light probing" — it's full hunt-like exploitation

`agent/triage.py::_body()` tells the agent to "probe lightly (read-only, via
Burp)" but `TRIAGE_MAX_TURNS = 8` (`agent/config.py:44`) gives it a full
8-turn tool-calling budget with no cap on request count. Observed on
tiktok.com's live run (`targets/tiktok.com/events.jsonl`, host
`lp.tiktok.com`, 2026-07-02T16:56-16:57Z): the triage agent used all 8 turns
and made 10 Burp requests per host, including `/graphql-explorer`,
`/package.json`, `/config/settings/production.yml`, `/internal/`,
`/graphql` (GET+POST) — hunt-class exploitation, not lightweight recon.

At 692 core-tier hosts (tiktok.com scope), each burning a near-full 8-turn
budget at ~50k input tokens/turn, triage alone accounts for hours of runtime
before the hunt phase can even start. This is why the run appeared frozen —
the phase machine order (`agent/orchestrator.py` recon → fingerprint →
triage → cve_analyst → hunt → validate → report) is correct; triage's
per-host cost is what's wrong.

### B. No AI reasoning is persisted, so the dashboard can't show "why"

`agent/deepseek/agent_loop.py::run_loop` keeps each turn's full message
object (including DeepSeek's `reasoning_content` chain-of-thought field —
see the comment "whole object -> carries reasoning_content") in the
in-memory `messages` list for the model's own context, but never writes any
of that to the event log. `agent/deepseek/provider.py::_emit_llm_call` only
emits one aggregated `llm_call` event per `run_agent()` call, with
model/token counts/cost/turn count — no reasoning text, no per-turn tool
call rationale.

Existing granular event types (`reasoning`, `decision`) are emitted only at
a handful of hand-picked moments (e.g. when a hunt candidate is promoted),
truncated to 200 chars, and only capture the *final* structured output —
not the turn-by-turn thinking that got there. The dashboard (Flow/Map views)
has a `llm_call` card/node today, but nothing behind it: clicking it just
shows the aggregate token/cost line and a raw JSON dump with no reasoning
content, because none was ever captured.

## Fix

### A. Cut triage's turn/request budget

- `agent/config.py`: `TRIAGE_MAX_TURNS` 8 → 3.
- `agent/triage.py::_body()`: add an explicit numeric cap to the prompt:
  `"Make AT MOST 2 HTTP requests total (e.g. / and one high-signal path).
  Do NOT enumerate config/internal/admin paths — that is the hunter's job,
  not triage's."`
- No change to phase order, dispatch, or ranking — this only bounds triage's
  per-host cost so wide-scope programs (tiktok-scale: hundreds of core
  hosts) clear triage in a reasonable time and reach hunt.

### B. Capture per-turn reasoning, surface it on the existing `llm_call` card

No new event type. The existing `llm_call` event (one per `run_agent()`
call) gains a capped `thoughts` array in its `detail`.

**Backend:**

- `agent/deepseek/agent_loop.py::run_loop`: add `thoughts_sink: list | None
  = None` parameter. On every turn that produces tool calls, append:
  ```python
  {"text": (msg.content or "")[:400],
   "reasoning": (getattr(msg, "reasoning_content", "") or "")[:1500],
   "tool_calls": [{"name": tc.function.name, "args": tc.function.arguments[:200]}
                  for tc in tool_calls]}
  ```
  to `thoughts_sink`, if provided. Cap is inherent (per-field char limits);
  the caller additionally keeps only the most recent 15 turns.
- `agent/deepseek/provider.py::complete()`: build `thoughts_sink = []`, pass
  through to `run_loop`, and hand it to `_emit_llm_call`.
- `agent/deepseek/provider.py::_emit_llm_call`: add
  `"thoughts": thoughts_sink[-15:]` to the emitted `llm_call` event detail.
  Bounded size regardless of a long hunt lap (max ~15 turns × ~2.1KB/turn
  worst case ≈ 32KB per event — acceptable given existing tool_run events
  already persist full stdout/stderr to disk and only summarize inline).
- `ClaudeCodeProvider` (the `--provider claude-code` legacy path) has no
  `reasoning_content` concept — its `llm_call` events simply won't carry a
  `thoughts` field. The dashboard treats it as optional. Not built out this
  pass since DeepSeek is the default/primary provider.

**Frontend — one new branch in the existing explain function, no new
components:**

- `dashboard/frontend/src/explain.js`: add a `case 'llm_call':` branch that
  reads `detail.thoughts` (for a raw Map node) or scans `subEvents` for
  `llm_call` sub-events and flattens their `.thoughts` (for a rolled-up Flow
  phase card), and turns each turn into:
  - a `quotes[]` entry from `reasoning` (fallback to `text` if empty)
  - a `lines[]` entry per tool call: `"<tool>(<args>)"`
- No changes needed to `NodeCard.jsx`, `storyline.js`, `MapView.jsx`, or
  `FlowView.jsx` — `llm_call` is already a rollup member in `storyline.js`
  and already a first-class node type in `MapView.jsx`
  (`HIDDEN_BY_DEFAULT` but toggleable); both already route the selected
  node/card through `DetailPanel` → `explain()`. Adding the `llm_call` case
  there is sufficient for both Flow and Map to show real reasoning content
  in the card that already exists.

## Testing

- `agent/tests/test_config.py`: assert `TRIAGE_MAX_TURNS == 3`.
- `agent/tests/test_triage.py`: assert the request-cap line is present in
  `_body()`'s generated prompt.
- `agent/deepseek/tests/test_agent_loop.py`: a fake `create_fn` returning
  tool calls across several turns, assert `thoughts_sink` accumulates capped
  text/reasoning/tool_calls, most-recent-15 retained.
- `agent/deepseek/tests/test_provider.py`: assert the emitted `llm_call`
  event's `detail["thoughts"]` matches the sink content, capped/sliced
  correctly.
- `dashboard/frontend/src/explain.test.js` (existing file): a `llm_call`
  node with `detail.thoughts` produces the expected `quotes`/`lines`; a
  `phase` rollup card with an `llm_call` sub-event surfaces the same.

## Out of scope

- No change to `ClaudeCodeProvider` reasoning capture.
- No UI redesign — reusing the existing card/node/DetailPanel exactly as-is.
- No change to how/when `reasoning`/`decision` events are emitted elsewhere
  in `orchestrator.py` — those stay as they are, additive not replaced.
- No retroactive backfill for already-running/completed engagements
  (existing `events.jsonl` files simply won't have `thoughts` on old
  `llm_call` entries; the frontend must not crash on a missing field).
