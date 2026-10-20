# Validation→Confirmed-Exploit Conversion — Design

**Date:** 2026-10-20
**Owner:** validation-conversion worktree (delegated by amaterasu-52)
**Scope (disjoint, assigned):** `agent/validate` path (orchestrator `_validate_candidate` +
`amaterasu-validate` role), `agent/impact_validation.py`, `agent/auth_hunt.py`,
`agent/replay.py`, `agent/verdict.py`, candidate→finding promotion.
**Explicitly NOT touched:** browser/crawl/chrome-MCP/`agent_browser`/`crawl.py` (amaterasu-52),
`dispatch.py`/`provider.py`/`hunt_runner.py`/`config.py` width-depth/`surface_gate.py` (fe).

## Intent / Why

Impact rate is ceilinged at ~13–19% not because the hunt fails to reach targets
(full-crawl runs report `surface_reached=True` on 95/95 hunted leads) and not for lack of
horsepower (opus+hybrid+strix = 17% @ $21.7 vs deepseek-only 19% @ $2.1). The ceiling is
the **candidate→confirmed-exploit conversion gap**: candidates are produced and promoted,
but a stable cluster never crosses from `detect` (1pt — class flagged at the right
endpoint) to `exploit`/`report` (3–6pt — demonstrable PoC).

### Evidence (eval/results/2026-10-19 crawl deepseek, 2026-10-20 no-crawl opus)

Same ~13 items stuck at `detect` across both runs:

| cluster | challenges | class | impact rate |
|---|---|---|---|
| reflected/API/DOM XSS | api-only-xss, client-side-xss-protection, dom-xss, reflected-xss, bonus-payload | xss | **0/5** |
| mutation-authz / logic | forged-feedback, forged-review, five-star-feedback, manipulate-basket, product-tampering | broken-access-control / improper-input-validation | low |
| race / anti-automation | repetitive-registration | broken-anti-automation | 0–100% (flaky) |
| GET-IDOR authz (works) | view-basket | broken-access-control | converts ✅ |

Plus: a run ended with **`unvalidated_candidates=15`** — candidates added to
`state["candidates"]` that `_validate_candidate` never ran on at all.

### Root causes (verified in code)

The validate gate already injects three deterministic-evidence blocks into the 7-Q LLM gate
(`_validate_body`): authz replay (`impact_validation.impact_check`), XSS reflection
(`xss_probe.xss_check`), battery oracle. The gate promotes on the LLM's confirm. The gap is
not the pattern — it is its **coverage**:

1. **Throughput leak (`unvalidated_candidates`).** `_validate_candidate` runs only inline in
   the hunt loop (orchestrator.py:2129), the battery bridge, and one re-dispatch path. There
   is **no validate-phase sweep** over residual `state["candidates"]`. Candidates added after
   budget exhaustion, by `_record_auth_candidates`, or by staged paths that were skipped, sit
   un-validated forever. `compute_status` (orchestrator.py:3151) counts them but nothing
   drains them.

2. **Race oracle dead for candidates.** `replay.burst`/`cross_burst`/`_race_verdict` are a
   deterministic, scope/egress-gated race primitive. `auth_hunt`'s *sweep* wires a **mutating**
   burst (confirm=True) over the authed surface (orchestrator.py:2548), but a **race-condition
   candidate surfaced by the normal hunt** never gets a burst oracle at the validate gate. So
   anti-automation/race leads fall to a read-only LLM validate that cannot demonstrate the race.

3. **Mutation-authz needs a write.** forged-review / manipulate-basket / product-tampering /
   five-star-feedback are only demonstrable by sending a state-changing request.
   `impact_check`'s replay correctly **refuses non-idempotent methods** (own baseline = None →
   returns None → read-only LLM validate → dies at `detect`). This is **ROE-correct**: the
   autonomous agent must not perform writes/deletes/spam (CLAUDE.md Safety; same reason
   `fuxploider`/`h1-race`/`multipart-mutator` are human-run only). **These challenges are
   structurally out of autonomous-conversion scope and this design does not try to auto-fire
   writes for them.** Honest ceiling, not a bug to paper over.

4. **XSS reflection → gate too strict (candidate for Slice 3).** `xss_probe` proves a marker
   reflected *unescaped*, but `_validate_body` tells the gate "confirm ONLY if reflected
   unescaped **or** you have independent proof of script execution"; the LLM, lacking execution
   proof, keeps rejecting genuine unescaped-reflection PoCs. 0/5. A context-aware probe that
   deterministically asserts "inert context-breaking marker survived unescaped in an executable
   HTML/JS context" meets the bug-bounty PoC bar for reflected XSS and should let the gate
   confirm.

## Goals

- **G1.** Zero `unvalidated_candidates` at run end: every residual candidate passes through the
  validate gate (ranked, budget-bounded).
- **G2.** Race/anti-automation candidates get a deterministic **read-burst** oracle injected as
  7-Q evidence, so a real read-observable race converts instead of dying at `detect`.
- **G3.** (Proposed, pending peer OK on XSS boundary) Reflected-XSS candidates whose inert
  context-breaking marker survives unescaped in an executable context convert.

## Non-goals

- Not touching recon/breadth/width/depth/horsepower (fe + amaterasu-52 own those).
- Not fixing session-liveness / `auth_untested` session capture (borders amaterasu-52's
  crawl/session domain; see memory `project_auth_hunt_zero_surface_without_crawl`).
- Not auto-firing writes to convert mutation-authz/logic challenges (ROE; §root-cause 3).

## Anti-goals (would make this a failure even if tests pass)

- **A1.** Any new autonomous write/delete/spam/DoS traffic. A mutating burst (confirm=True) in
  the candidate-validate path is forbidden; only bounded **read** bursts (confirm=False, GET)
  are allowed, exactly as CLAUDE.md blesses.
- **A2.** Weakening the gate into a rubber stamp — raising promotion by promoting junk.
  False-positive count must not rise. Deterministic evidence only *supports* the gate; the
  LLM gate still owns promote, and empty/null evidence remains grounds to REJECT.
- **A3.** Touching any out-of-scope module (§Scope).

## Constraints

- Every external seam injectable (`--mock`/tests stay honest) — match existing
  `impact_validation`/`replay` style (fail-safe, never raises, egress-only transport).
- Deterministic code wherever possible; no new auto-LLM phase.
- Full suite green offline:
  `cd amaterasu && CUDA_VISIBLE_DEVICES="" HF_HUB_OFFLINE=1 TRANSFORMERS_OFFLINE=1 python3 -m pytest agent/tests --timeout=90`.

## The decided how

### Slice 1 — validate-phase candidate drain (G1) — COMMITTED

A deterministic drain at the `validate` phase boundary: iterate residual
`state["candidates"]` per host (skip already-confirmed/duplicates via existing
`is_duplicate_finding`), rank by impact tier + confidence, and run the **existing**
`_validate_candidate` on each under a bounded budget (reuse/derive from the validate budget
so it cannot reintroduce token blowups — cf. `project_validate_turn_cap_fix`). Pure plumbing:
no new traffic class, no gate change. Emits a `validate_drain` subsystem event so a skipped
drain is attributable (same discipline as `impact_validation`/`xss_probe` telemetry). Directly
zeroes `unvalidated_candidates`.

### Slice 2 — race read-burst oracle in validate (G2) — COMMITTED

New deterministic module seam `race_validation.race_check(cand, *, scope_gate, send_fn, …)`
(mirrors `impact_validation.impact_check`: `skip_reason` + fail-safe `race_check`), fired from
`_validate_candidate` when the candidate class is race/anti-automation and a GET-idempotent
instance is buildable. It calls `replay.burst(instance, confirm=False, …)` (read-only; replay's
destructive gate refuses non-idempotent, so this can never mutate) → `_race_verdict`. A new
`_validate_body` evidence block ("DETERMINISTIC RACE BURST — N/n concurrent reads succeeded,
expected ≤ M") injects the verdict; `confidence:"strong"` (successes > expected_max) supports
confirm, `"none"` is grounds to reject. Same attributable-skip telemetry.

### Slice 3 — context-aware XSS reflection evidence (G3) — PROPOSED (peer OK on boundary)

Extend `xss_probe` to classify *where* an inert context-breaking marker lands (HTML-body /
attribute / JS-string / escaped / dropped) using benign, non-executing markers only, and
upgrade the `_validate_body` XSS block so that "inert breakout survived unescaped in an
executable context" is stated as deterministic PoC-grade evidence (meeting the reflected-XSS
bounty bar) rather than hedged behind "or independent proof of execution". HTTP-reflection
only — no browser, no executing payload (distinct from amaterasu-52's frontend-vision XSS
lever and fe's routing lever; flagged for the boundary call).

## Left to the builder

- Exact ranking key for the Slice 1 drain (propose: `impact_tier` desc, then `confidence`
  desc, then insertion order) and the drain budget formula.
- Which canonical class tokens map to "race/anti-automation" for Slice 2's `skip_reason`
  (reuse `vuln_catalog.normalize_vuln_class`; mirror `impact_validation._AUTHZ_*`).
- Whether Slice 2 also needs `cross_burst` (two-identity race) when ≥2 identities exist, or
  single-identity `burst` suffices for the first cut.
- Slice 3 marker/context-classifier details (only if peer greenlights the boundary).

## Verification

- TDD per slice (red→green), deterministic with injected seams + `FakeProvider`.
- Offline suite green (command above). No live `run_eval` without pinging amaterasu-52
  (shared juice-shop:3000; orphaned chrome-devtools-mcp hazard).
- Success signal (coordinated live eval, later): `unvalidated_candidates` → 0; at least the
  race cluster converts `detect`→`exploit`; false-positive count does not rise.
