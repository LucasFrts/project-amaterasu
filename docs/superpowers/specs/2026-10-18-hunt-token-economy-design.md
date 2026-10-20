# Hunt token-economy & reachability — design

**Date:** 2026-10-18
**Status:** approved (via /goal directive — implement all 4 + merge to main)
**Evidence:** run `targets/localhost/localhost/events.jsonl`, sha 726aeed (the 2026-10-17
regressed run). Full telemetry analysis in memory `project_validate_turn_cap_fix` sibling
notes + `project_impact_rate_regression_2026_10_17`.

## Intent / why

The 2026-10-17 run spent $3.17 with validate (fixed: 3f5fede) and hunt as the two
dominant phases. Beyond the validate turn-cap already merged, the remaining telemetry
shows the hunt loop burning budget on work that reaches nothing and re-doing work it
already did. This is both a cost problem and a **correctness** problem — a plausible
semi-deterministic contributor to the 27→15 impact-rate depth loss (budget spent on
unreachable invented-API guesses instead of deep-hunting real surface).

## Goals

Four fixes, each generic (not Juice-Shop-specific), deterministic-code-first, TDD'd,
merged to main independently.

- **#1 probe-per-lead (reachability pre-check).** 39% of hunt_verdicts had
  `surface_reached=False` (25/64) + 26 "capped". `UNREACHABLE_SURFACE_CAP=6` only fires
  on 6 *consecutive* misses (interleaved misses → fired 0x this run) and only *demotes*
  quota, never probes. Add a cheap deterministic reachability probe for a lead's
  endpoint BEFORE spending an LLM hunt; a dead/404 lead is skipped (or deep-demoted), not
  hunted. This is exactly what orchestrator.py:2062-2069's own comment prescribes
  ("needs a reachability probe per lead, not an inference from absent telemetry").
- **#3 rag fit-to-cap.** `rag_search` returned ~9.6KB/call but `TOOL_OBS_CAP_BYTES=2048`
  truncates to 2KB before the transcript — 47/48 calls truncated, so the agent reads
  ~20% of what it retrieves → poor grounding → wrong/invented paths (feeds #1). Make RAG
  results fit the observation cap: fewer/tighter chunks (lower default `k` and/or
  per-hit char budget) so the full result is readable and actually grounds the hunt.
- **#2 token reuse.** 121 auth/login/token curls = 18% of 663 shells; hunts
  re-authenticate from scratch repeatedly (13× same reset-password POST). No session/token
  reuse across hunts. Establish/inject a reusable token or session context so a hunt does
  not re-login when one is already available (`session.py`/`credentials.py` exist).
- **#4 lead clustering.** 73 hunts on a single host (breadth dogpile from
  vuln_class_breadth S1-S5) with many near-duplicate leads. Cluster/dedup near-identical
  leads (by endpoint × class) before dispatch so one representative is hunted, not N.

## Non-goals / anti-goals

- NOT lowering `UNREACHABLE_SURFACE_CAP` blindly — the conservative design is deliberate
  (absent telemetry ≠ truly unreachable; a hunt may clear an endpoint without recording a
  probe). #1 must use a POSITIVE reachability signal (a probe), not a lower miss threshold.
- NO Juice-Shop-specific logic in `agent/` pipeline (per `feedback_generic_over_juiceshop`).
- Do not abandon a rich worklist mid-coverage (the `_next_no_progress` failure mode).
- Do not touch e5's strix_exploit / PHASES work or 5d's eval-oracle work.

## Constraints

- Shared working tree: session e5 has uncommitted edits in `agent/config.py`,
  `agent/orchestrator.py`, `agent/provider.py`, `agent/mcp/arsenal_mcp_server.py`,
  `agent/tests/test_orchestrator.py`, `eval/run_eval.py` (strix default-on; PHASES top +
  strix block ~2170). My items #1/#2/#4 also touch config.py/orchestrator.py → cannot
  `git merge` them until e5 commits (merge would clobber their uncommitted edits). #3 is
  `rag/`-only → mergeable now.
- All work built in git worktrees off main (3f5fede) for isolation.

## How (decided)

- **Sequence:** #3 → #1 → #2 → #4. #3 is unblocked + isolated + feeds #1's grounding.
  #1 is highest impact. #2/#4 share the dispatch path, done after #1 to avoid churn.
- **Isolation:** one worktree + branch per item off main. TDD each. Merge to main per
  item. #3 merges immediately; #1/#2/#4 merge after e5 commits their strix work (rebase
  on new main first; e5's regions differ from mine → low conflict risk).
- **Verification:** unit tests per item (`python3 -m pytest` from inside repo). The real
  acceptance (impact-rate / confirmed-count delta) is a same-sha eval re-run, noted for
  later — not gating the merges.

## Left to the builder

- Exact RAG knob(s) for #3 (default `k`, per-hit char cap, or a fit-to-budget assembler)
  — whichever makes the full result land under `TOOL_OBS_CAP_BYTES` while keeping the
  most relevant hits.
- The reachability probe primitive for #1 (reuse `REACHABILITY_PROBE_TIMEOUT`; a HEAD/GET
  through the scope-gated runner) and where in the dispatch path it gates.
- The session/token carrier for #2 (extend existing session context injection).
- The clustering key + representative-pick for #4.
