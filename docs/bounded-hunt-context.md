# Spec — Bounded Hunt Context (token-economy, deep fixes)

Status: proposed (not implemented). Follows commit `02468a6` which landed the
*mitigations* (`hunt_max_turns`, ROE body-cap, triage tier, content discovery,
report skip, recon resume-dedup). This spec covers the two **root** fixes that
those mitigations only patched.

## The shared problem

A hunt is one `provider.complete()` call = one agent loop that runs up to N
internal turns. Every turn re-sends the entire growing transcript (system prompt
+ all prior turns + **all tool outputs**). Tool outputs dominate the growth:
full `curl` HTML/JSON dumps, `nuclei` output. Cost per session ≈
`O(turns × avg_context)`, and `avg_context` itself grows with turns → roughly
quadratic. The airbnb run peaked at **6.45M input tokens in a single 40-turn
hunt session**.

The orchestrator cannot see or trim inside that loop. `hunt_max_turns` caps the
turn count (linear lever); the ROE asks the agent to self-limit dumps
(unreliable — the LLM may ignore it). The two deep fixes attack the two
multiplicands directly:

| Fix | Attacks | Multiplicand |
|---|---|---|
| **A. Tool-output cap (point 2)** | per-turn context size | `avg_context` |
| **B. Intra-session compaction (point 1)** | transcript accumulation | `turns × growth` |

## Provider reality (decides what's feasible where)

- **DeepSeek provider** (`agent/deepseek/provider.py`) — **WE own the tool loop**
  (the `ToolExecutor` runs Bash/curl and appends output back into `messages`).
  This is the **default** provider and where the airbnb spend happened. Both A
  and B are fully implementable here.
- **ClaudeCodeProvider** (`claude -p`) — the tool loop runs **inside** the CLI
  subprocess; our provider only sees the final result text. We **cannot** cap
  tool output here (A is not possible). B is still partly possible because each
  `run_agent` is already a fresh `claude -p` process — we control the prompt, so
  we can chain short sessions with a carry-forward summary.

Conclusion: target the **DeepSeek path** (default + the actual offender). Treat
claude-code as best-effort (B only) and document the A limitation.

---

## Part A — Provider-enforced tool-output cap (point 2) — ✅ SHIPPED

Landed on the DeepSeek path: `cap_observation()` in `agent/deepseek/tools.py`
truncates every tool observation to head+tail (config `TOOL_OBS_CAP_BYTES=2048`,
`TOOL_OBS_HEAD=1400`, `TOOL_OBS_TAIL=400`) before it is appended to the
transcript; `ToolExecutor.execute` records the original length + a `truncated`
flag in the `tool_call` event. Marker tells the agent to re-run with a filter to
see more. Disk-dump + path-reference (below) deferred as a follow-up. Original
design retained below for reference.



**Goal:** deterministically bound the bytes any single tool observation adds to
the transcript, so the agent cannot blow context by dumping a full page —
regardless of whether it obeys the ROE.

**Where:** the DeepSeek `ToolExecutor`, at the point it turns a tool result into
the observation appended to `messages`.

**Design:**
- New `cap_observation(text, *, tool)` helper. Default: keep head+tail
  (`first HEAD bytes` + `last TAIL bytes`) joined by `…[N bytes truncated]…`.
- Smart extract for known-noisy tools: for an HTTP fetch (`curl -i` / httpx),
  prefer status line + headers + body head; for `nuclei`, the matched lines.
- Full untruncated output is already written to the evidence dir by the
  instrumented runner (`result_ref`). Put that path in the observation so the
  agent can `grep`/`head -c` it if it genuinely needs more — turning an
  uncontrolled dump into an explicit, cheap pull.
- Config (in `agent/deepseek` config or `agent/config.py`):
  `TOOL_OBS_CAP_BYTES` (default ~2048), `TOOL_OBS_HEAD`, `TOOL_OBS_TAIL`.
  Injectable so `--mock` and tests stay deterministic.

**Risk:** low. Provider-local, no orchestrator change. Worst case the agent has
to issue one extra filtered read — far cheaper than re-feeding a full dump every
turn.

**Effort:** small (1 file + helper + tests).

---

## Part B — Intra-session compaction (point 1) — ✅ SHIPPED (default off)

Landed in `agent/hunt_runner.py` (`run_hunt` + `extract_carry_forward`), wired
into the orchestrator hunt dispatch. When on, a hunt's per-case budget is spent
as `ceil(max_turns / HUNT_LAP_MAX_TURNS)` short laps; between laps the agent
emits `{"status":"continue","carry_forward":"…"}` and the next lap is seeded with
only that summary (via `_hunt_body(..., carry=, allow_continue=)`), never the full
transcript. A candidate list or consult request ends the chain. Provider-agnostic
(each lap is its own `run_agent` call). Gated by config `HUNT_COMPACTION` (default
False) / CLI `--compact-hunt`; a budget that fits one lap stays a single session,
so default behavior is unchanged. **Next: measure input-token delta on a real run
with `cost_report.py` before defaulting it on.** Original design below.



**Goal:** cap the transcript-growth term by replacing one long session with a
short chain of sub-sessions, each seeded with a compact summary instead of the
full prior transcript.

**Where:** orchestrator hunt dispatch (currently one
`run_agent("hunt", max_turns=hunt_max_turns(...))`).

**Design:**
- Replace the single dispatch with a bounded loop of `K` sub-sessions of
  `max_turns=m` each (e.g. K=4, m=10 — roughly the same total turn budget, but
  the transcript is reset each lap).
- Between laps the orchestrator extracts a **carry-forward summary** from the
  sub-session's JSON reply (add a `carry_forward` / `state_note` field to the
  hunt persona schema: what was tried, current hypothesis, next step, any
  partial evidence refs) and seeds the next lap's prompt with **only** that
  summary — never the full prior transcript.
- Early-stop the chain when the agent signals done / emits a candidate / asks to
  consult (existing consult + no-progress paths already give the signals).
- Total cost ≈ `K × small_base` instead of one `O(m²)` blob.

**Trade-off:** the agent loses fine-grained working memory between laps —
mitigated by the quality of `carry_forward`. Needs the hunt persona updated to
always emit it.

**Risk:** medium. Touches the hunt loop, the persona schema, and summary
extraction. Ship behind a flag (`--compact-hunt` or a config bool), default off
until measured.

**Effort:** medium (orchestrator hunt loop + persona + extraction + tests).

---

## Sequencing

1. **A first** — lower risk, provider-local, biggest immediate win on the
   default path. Land + measure.
2. **B second** — behind a flag; measure the input-token delta on a
   representative host with `agent/cost_report.py` before defaulting it on.

## Validation

- Reproduce a high-token host under `--mock` with a fake runner that returns a
  large stdout; assert the observation appended to `messages` is capped (A) and
  that a K-lap hunt's total recorded `input_tokens` is bounded vs the
  single-session baseline (B).
- `agent/cost_report.py` on a real (or replayed) run: target the 6.45M-class
  session dropping to the low hundreds-of-K.
- Keep all deps injectable so `--mock` + tests stay deterministic (cap sizes,
  K/m, summary extractor).
