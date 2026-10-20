# Phase 3 — Source-Grounded Strategy & Business-Logic Brief — Design (REDUCED, SAFE)

**Date:** 2026-10-19
**Author:** amaterasu-9c (Phase 3; approved by user)
**Branch:** `feat/phase3-analog-speculative` (stacked on Phase 2)
**Status:** design — awaiting build
**Builds on:** Phase 1 miner + Phase 2 (analog_precise / analog_clone / analog_catalog).

## Why this is the REDUCED design (builder-check driver)

The original Phase 3 (search GitHub for same-niche OSS, clone, mine, reason) was
reviewed and found to rest on two broken/unsafe foundations:

1. **GitHub search over rotating egress is unreliable/unsafe.** Unauthenticated
   repo-search is ~10 req/min and code-search needs auth; over shared VPNGate exit
   IPs GitHub serves 403/secondary-rate-limit, so unauth yield is ~0. The only
   alternative — sending a GitHub PAT — transmits a credential through an
   **untrusted rotating VPN exit**, a token-leak the ROE model forbids. So niche
   discovery is either a mostly-dead path or an unacceptable credential risk.
2. **The business-logic "program" it fed is mostly not built.** There is no
   `logic_hunt` PHASE (only a persona `routing_gate` picks for a `business-logic`
   lead); `state["hypotheses"]` drives nothing (report + strategist memory only).
   The only live lever to a BL hunt is a `business-logic` entry in `suspected`
   getting dispatched and routed to the `logic_hunt` persona.

Plus: emitting a *different* project's mined routes as the target's surface floods
the worklist with phantom routes (ranking can't keep them below recon-confirmed
because `impact_tier` is the primary sort key), burning budget.

**So Phase 3 is reduced to its safe, high-value core:** a source-grounded
**strategy + business-logic brief**. No GitHub search, no PAT, no speculative
per-route surface flooding. It reasons over source we ALREADY have in hand
(Phase-2 precise analog or `--source-dir` own-source) plus the deterministic
fingerprint + sector, and emits (a) business-logic bypass **hypotheses** (report)
and (b) a bounded set of `business-logic`/class **suspected** entries that the
EXISTING dispatch → `logic_hunt` persona actually consumes. The niche-GitHub-
search variant is explicitly deferred until there is a safe search path AND a
built BL program.

## Goals

1. **One LLM "analog strategist" pass** (`analog_strategist` role, advice-only,
   budget-bounded to one call/run, DeepSeek-tier) over: the fingerprint, the
   `detect_sector` result, and a compact summary of any source catalog already
   mined this run (Phase-2 analog routes/sinks, or own-source). Produces strict
   JSON `{internal_model, scenarios:[{title,why,vuln_class?}], business_logic_
   hypotheses:[{title,why,evidence?}]}`.
2. **Business-logic hypotheses → report** via the Phase-1 `_merge_hypotheses` +
   `_render_hypotheses_block` (source-grounded hypotheses section), never confirmed.
3. **Scenarios with a vuln_class → `suspected`** via `triage.merge_suspected`, so
   the existing hunt dispatch routes a `business-logic` (or other) class to the
   `logic_hunt`/matching persona — the one lever that actually drives a hunt.
4. Skipped under `--sandbox`; one call/run; fail-open (malformed/empty reply →
   no brief, hunt proceeds).

## Non-Goals / Anti-Goals

- **No GitHub search, no network, no PAT.** Removed entirely (the unsafe/unreliable
  part). Deferred to a future phase with a safe search path.
- **No speculative per-route surface items.** The brief seeds `suspected` classes
  + hypotheses, NOT fabricated target URLs — avoids phantom-route budget burn and
  the ranking problem.
- **Never confirmed.** Business-logic output is hypotheses + class signals; the
  live hunt + 7-Q gate still own promotion.
- **No dependency on an unbuilt BL program.** Uses only the live
  `suspected`→dispatch→`logic_hunt`-persona path that exists today.

## Constraints (grounded in main + Phase 1/2)

- `agent/sector.py:detect_sector(fp, context_text) -> [{sector,confidence,evidence}]`.
- `agent/triage.py:merge_suspected(det, agent)` unions by vuln_class, keeps higher
  confidence — the merge point for scenario classes.
- `_merge_hypotheses` / `_render_hypotheses_block` (orchestrator, Phase 1) — the
  report hypotheses path, idempotent.
- `run_agent("<role>", body, in_scope, *, provider, model, thinking)` — the LLM
  dispatch; a new `agent/roles/analog_strategist.md` persona (advice-only).
- The source summary comes from what Phase 2 / own-source already mined this run
  (available on the host's surface as `source`-tagged items, or re-summarized from
  the mined catalog) — NO new clone/search.
- `--sandbox` + one-call budget as Phase 1/2.

## The How — decided

### `agent/analog_strategist.py`

`strategy_brief(fp, sector, source_summary, host, *, provider, model, run_agent_fn,
sandbox, budget_used, elog=None) -> dict | None`:
1. `--sandbox` or no budget → None.
2. Build a compact body: fingerprint product/tech, top sector, and a short digest
   of the mined source (top routes/sinks with file:line) if any — else "no source;
   reason from sector + product knowledge."
3. `run_agent_fn("analog_strategist", body, ...)` → parse strict JSON; malformed →
   None (fail-open).
4. Return `{internal_model, scenarios, business_logic_hypotheses}`.

### Orchestrator wiring (inside run(), after the Phase-2 analog fold, once per host)

- Guard: `not sandbox and not sd.state.get("_strategy_done")`, one LLM call/run
  (a run-level budget counter).
- Call `strategy_brief(...)`; on a brief:
  - `business_logic_hypotheses` → convert to the hypothesis shape
    `{vuln_class:"business-logic", host, evidence:{...}, confirmed:False}` and merge
    via `_merge_hypotheses` into `sd.state["hypotheses"]` (surfaces in the report).
  - `scenarios` with a `vuln_class` → `triage.merge_suspected(sd.state["suspected"],
    [{vuln_class, signal:title, confidence:0.5, evidence:why}])` so dispatch routes
    them (a bare `business-logic` suspected entry → `logic_hunt` persona).
  - persist the brief to `sd.state["strategy_brief"]` for audit.
- `sd.state["_strategy_done"] = True`.

### LLM role (`agent/roles/analog_strategist.md`)

"You are given a fingerprint, a sector, and (optionally) code summaries from the
target's own or analog source. Infer the likely internal model; produce ranked
attack scenarios and business-logic bypass hypotheses with reasoning. Advice only
— never send traffic, never claim a finding confirmed. Output STRICT JSON
{internal_model, scenarios:[{title,why,vuln_class}], business_logic_hypotheses:
[{title,why,evidence}]}."

## What's left to the builder

- The source-summary digest format + size cap.
- The run-level one-call budget wiring (reuse the consult/budget pattern).
- Which scenario vuln_classes to admit into `suspected` (default: `business-logic`
  + any canonical class via `normalize_vuln_class`; drop unknowns).
- Whether a non-sandbox run with NO source at all should still spend the LLM call
  on sector-only reasoning (default: yes, but only when a sector is detected, to
  avoid a content-free call).

## Testing

- Unit: `strategy_brief` with a fake `run_agent_fn` — parses a well-formed JSON
  brief; `--sandbox` → None; malformed reply → None (fail-open); no budget → None.
- Unit: business_logic_hypotheses map to the hypothesis shape and dedup via
  `_merge_hypotheses`; never land in `confirmed`.
- Unit: scenarios with a vuln_class merge into `suspected` via `merge_suspected`;
  unknown/empty class dropped.
- Unit: a bare `business-logic` suspected entry is dispatch-eligible (routes to the
  `logic_hunt` persona) — guards the one live BL lever.
- Integration (`--mock`): the strategy pass runs once per host, fail-open on a
  malformed reply, skipped under `--sandbox`.

## Safety

No network, no credentials, no new target traffic. Output is hypotheses + class
signals, never confirmed. `--sandbox` disables the phase. The deferred niche-
search variant is the only part that ever touched the network, and it is removed.
