# Grey-box & Source-Analog Hunting — Design

**Date:** 2026-10-19
**Author:** amaterasu-9c (assigned by amaterasu-cf; approved by user)
**Branch:** `feat/greybox-source-hunting`
**Status:** design — awaiting build

## Intent & Why

amaterasu is **black-box only** today: it reaches a target over live HTTP
(recon → fingerprint → triage → hunt) and never reads code. A whole class of
real, high-impact bugs is **structurally invisible** to that approach — the
vuln lives behind an experimental flag, an opt-in feature, or a config default
that is OFF, so no external probe ever reaches it.

Concrete, grounding case (session a7, 2026-10-19): **two real SSRF leads on
Elastic 9.5.5** — Kibana Agent Builder plugin-install (no allowlist + redirect,
`agentBuilder:write`) and ES|QL federation HTTP datasource — that recon/triage/
hunt cannot see because they are experimental-flag / opt-in / config-gated.
Only **reading the source** finds them.

This project makes source-reading a **first-class, always-on** input to the
hunt, in three capabilities, plus one real benchmark flag.

## Goals

1. **Capability A — own-source miner (deterministic).** Read the target's own
   source (when present) with ripgrep, extract gated routes, dangerous sinks,
   and authz-gap routes, and fold them into the existing hunt worklist
   ("surface") with `file:line` evidence. Resolve the Elastic case.
2. **Capability B1 — precise analog agent (LLM).** From the fingerprint,
   identify the *exact* product/framework the target runs (e.g. `elastic/kibana`,
   `discourse/discourse`), clone it, and mine it with the same miner. High
   confidence — this is literally the code the target runs.
3. **Capability B2 — speculative analog agent (LLM).** Search GitHub for
   open-source projects in the *same niche*, read them, and reason about how the
   target likely works internally → attack methodology, hunt scenarios, and
   **business-logic bypass** ideas. Lower confidence, broader inspiration.
4. **`--sandbox` flag (real).** A **blind-benchmark** mode (see Non-Goals for the
   inverted meaning). Lets us run against a target we *own* the source for
   (Juice Shop) **without reading it**, to measure the tool's honest black-box
   impact and compare across systems.
5. **Honest eval.** The black-box eval baseline is never contaminated by
   source-reading; a separate grey-box eval arm measures the *gain* from source.

## Non-Goals / Anti-Goals

- **`--sandbox` is NOT a white-box switch.** It does the opposite: it *forbids*
  reading the target's real source even when present. Everything source-derived
  (A, B1, B2) is OFF under `--sandbox`. The measured number is pure black-box
  capability. (This was the user's explicit correction.)
- **No per-capability opt-in flags.** A, B1, B2 are **always on** by default;
  we do not scatter `--enable-X` knobs. Source present → A runs. Fingerprint
  resolvable → B1 runs. The only real flag is `--sandbox` (turns them all off
  for blind benchmarking) and the existing optional `--source-dir` *pointer*.
- **Not a new orchestrator phase.** Capability A inserts at the existing
  `seed_surface` seam, not as a new `--phases` token. (B1/B2 are agents that
  feed the same seam.)
- **Source leads are never auto-confirmed.** A source hit is a *hypothesis* with
  evidence; it still passes the live scope gate, the live hunt, the 7-Q
  validation gate, and the post-PoC scope audit. Reading source changes *where
  we look*, never *what we promote*.
- **No business-logic program duplication.** B2's business-logic output feeds
  the existing business-logic program (`project_business_logic_program`), not a
  parallel one.
- **Anti-goal:** a grey-box run that silently poisons the black-box eval number.
  If that can happen, the design has failed.

## Constraints (grounded in main @ `c186d0c`)

- **Surface struct** (`agent/blackboard.py`): a surface item is a dict; the
  blackboard `add_surface` dedups by `(url, param, vuln_class)`. New source
  leads MUST key cleanly under that tuple (distinct `vuln_class`/`param` → not
  dropped).
- **Producer template** (`agent/js_api_miner.py:catalog_to_surface`): emits
  `{url, host, param, vuln_class, impact_tier, rank_boost, method, resource,
  case, source}` via the shared `endpoint_vuln_classes` matrix. Capability A's
  converter mirrors this shape exactly and adds `evidence:{file,line,snippet}`
  and optional `gated_by`.
- **Insertion seam** (`agent/orchestrator.py` main): `seed_surface` is assembled
  beside `crawl_seed` and `js_seed`, then handed to `run()`; `run()` folds it in
  per host via `sd.add_surface(...)` (filtered to the host). Dedup unions for
  free. This is the single insertion point — no run()/phase-machine change.
- **⚠ CENTRAL TENSION — the reachability gate (corrected after builder-check).**
  Two distinct mechanisms, both verified against `c186d0c`:
  1. **Promotion gate** — `_lead_outcome` (orchestrator.py:462) promotes to
     "confirmed" only when `surface_reached` is true; otherwise the lead falls to
     `("capped", "no_candidate")`. A flag-gated route probed blind returns a
     404/blocked → `surface_reached=False` → never auto-promoted.
  2. **Quota demotion (NOT an abort — the doc's earlier "abort" framing was
     wrong)** — on `unreachable % UNREACHABLE_SURFACE_CAP == 0` (=6, `config.py`)
     the loop (orchestrator.py:~2478) emits an `unreachable_streak` telemetry
     event and **halves the host's remaining hunt quota** (`_demote = _left // 2`
     via `_reclaim_budget`). It does not abort the host, but it starves it.
  **Config-gated source leads look unreachable by default probe** (the feature is
  OFF), so without handling they would (a) never auto-promote and (b) burn the
  unreachable streak and halve the host's budget — starving exactly the leads
  this project targets. **Resolution: see "Reachability exemption" below. The fix
  must neutralize BOTH the streak increment AND the quota demotion for
  source-grounded leads — a builder fixing only the streak (per the stale framing)
  fixes the wrong half.**
- **Class canonicalization:** route source `vuln_class` values through
  `vuln_catalog.normalize_vuln_class`; class-only findings merge via
  `triage.merge_suspected`.
- **Deterministic-first (CLAUDE.md):** Capability A is pure ripgrep + code, no
  LLM. Only B1/B2 (genuine judgment: "which repo is this", "imagine a scenario")
  are LLM agents.
- **Reading local source has no scope-gate concern** (it is local disk, not the
  target). Emitted *lead URLs* still pass `ScopeGate` + post-PoC audit as today.

## The How — decided

### Capability A — own-source miner (`agent/source_miner.py`, net-new)

Pure functions + an injected I/O seam (mirrors `js_api_miner` so `--mock`/tests
stay honest). No existing ripgrep/sink module exists — this is net-new;
`ripgrep` is available, and `arsenal/runner.py` has scoped-run infra if a
sandboxed exec is ever wanted (not required — reading local source is safe).

**Inputs:** `source_dir` (local path), `apex`, `in_scope`, `base_url`.

**Pipeline (all ripgrep-backed, deterministic):**
1. **Route table** — extract declared routes incl. **gated** ones (routes behind
   an `if (config.X)` / feature-flag / experimental guard). Each route records
   `path`, `method`, and `gated_by` (the flag/config name) when guarded.
2. **Sink hits** — ripgrep a curated sink catalog (SSRF: outbound http client on
   user-controlled URL; RCE/cmdi: exec/spawn/eval; deser; path-traversal; etc.),
   recording `{file, line, class, param, nearest_route, snippet}`.
3. **Authz-gap routes** — routes that lack an auth/authz guard that sibling
   routes have (missing-middleware heuristic).

**Extraction priority** (grounded in `IMPACT_CLASSES`): (1) hidden/experimental/
config-gated routes — the a7 case, highest leverage; (2) SSRF sinks; (3) deser/
rce/cmdi sinks; (4) authz-gap routes. Hardcoded secrets are explicitly
**lower** priority (overlaps leaklens) — out of scope for Phase 1.

**Converter** (`source_catalog_to_surface`, mirrors `catalog_to_surface`):
maps each finding to a surface item:
```
{url, host, param, vuln_class, impact_tier, rank_boost, method, resource,
 case: "source", source: "source_miner",
 evidence: {file, line, snippet}, gated_by: <flag|null>}
```
`vuln_class` normalized via `vuln_catalog`; per-endpoint vuln-class fan-out via
`endpoint_vuln_classes` reused verbatim.

**Reachability exemption + the two lead sub-types (THE key decision, revised
after builder-check #1).** A surface item carrying `evidence` + optional
`gated_by` is a **source-grounded** lead. Source-grounded leads split in two,
and the split is what keeps the 7-Q gate intact (CLAUDE.md: "Findings without a
demonstrable, in-scope PoC are never reported"):

- **(a) Reachable-once-pointed** — an opt-in / experimental feature that IS
  reachable by an attacker who holds the right privilege or toggles an
  attacker-controlled param/header (the a7 Elastic shape: Agent Builder
  plugin-install needs `agentBuilder:write`; ES|QL federation datasource is
  reachable by any user who can run ES|QL). These are **normal worklist leads**
  — the miner's value is pointing the authed/parametrized live hunt at the exact
  route+sink so it builds a **real live PoC**. Promotion proceeds normally
  through `surface_reached` + the 7-Q gate. **No gate weakening.**
- **(b) Config-gated-off, no attacker-reachable toggle** — the feature is OFF
  server-side and the attacker cannot enable it. There is no live PoC, so by
  CLAUDE.md it is **never promoted to a confirmed finding**. It lands as a
  **source-grounded HYPOTHESIS** (mirroring how strix findings "land as
  scope-audited hypotheses, never auto-confirmed"), reported in a dedicated
  "source-grounded hypotheses" section with its `file:line` evidence and
  `gated_by` flag, clearly marked not-confirmed.

**Reachability exemption** (applies to source-grounded leads while the hunter
works sub-type (a), and permanently for (b)): the lead must neutralize BOTH
mechanisms from the Central Tension — (1) a `source_grounded` miss does NOT
increment the unreachable streak (`_next_unreachable` ignores it), and (2) it
does NOT trigger the host quota demotion. Implement by threading a
`source_grounded` flag on the lead/verdict metadata already flowing through the
loop and excluding such leads from the unreachable accounting entirely.

**`gated_by` HINT** is injected into the hunt prompt for sub-type (a) leads
("this route is gated by config/privilege `X`; find the auth/param that reaches
it and demonstrate a live PoC — do not treat the default 404 as a dead end").
For sub-type (b) the hint tells the hunter to record the hypothesis with
evidence and move on (no live PoC possible).

We do **not** modify the validate role persona or `_lead_outcome`'s promotion
gate to accept a "reportable-without-live-PoC" category — that would weaken the
7-Q gate. The only report-path addition is the hypotheses section fed from
state (bounded, mirrors strix). This keeps the "one seam + exemption" scope and
leaves impact-first promotion untouched.

### Insertion (`agent/orchestrator.py`, one seam)

Build `_source_seed_surface(source_dir, apex, in_scope, base_url)` beside the
existing `crawl_seed` / `js_seed`, fold its output into the `seed_surface=`
assembly. `run()` already unions via `sd.add_surface`. Class-only source
findings (a sink with no concrete route) merge via `triage.merge_suspected`.

**Source resolution:** explicit `--source-dir PATH` (an **input**, never
agent-reachable) wins; else auto-detect a conventional adjacent clone in the
target workdir. Under `--sandbox`, resolution is **skipped entirely** (no source
read).

### `--sandbox` flag (blind-benchmark mode)

A single orchestrator CLI flag. When set:
- Capability A source resolution is skipped (no own-source read).
- B1 and B2 agents do not run (no analog read either — purest blind baseline).
- `assert_blackbox` remains as a defense-in-depth guard (belt-and-suspenders):
  even if a path leaks a clone into an agent-visible dir, the wall still fires.

**Eval honesty — provenance, not path-containment (revised after builder-check
#3).** `assert_blackbox` only checks filesystem containment of an explicitly
-passed `source_clone`; both eval arms pass the *same* `scope_dir`/`agent_workdir`,
and Capability A reads source over its own injected deterministic I/O (not the
agent Read tool / workdir), so a containment check cannot distinguish the arms
and the honesty guarantee can't rest on it. Instead:

- The run records a **provenance flag `source_read: true|false`** in its
  telemetry/manifest (set true the moment Capability A/B1/B2 reads any byte of
  source; false under `--sandbox`, which skips resolution entirely).
- The **black-box eval arm asserts `source_read == false`** on the finished run
  (fail-loud if a source byte was read). The **grey-box eval arm asserts
  `source_read == true`** and reports its source-lead count + the delta vs the
  black-box baseline.
- The grey-box arm points `--source-dir` at the already-cloned
  `eval/targets/<bench>`. `--sandbox` gates source *resolution*; the provenance
  assertion is the real invariant. `assert_blackbox` stays as a secondary guard.

No code path lets the hunt agent flip `--sandbox` or forge the provenance flag
(both are set by the orchestrator/eval harness, outside agent reach).

### Capability B1 — precise analog agent (`agent/roles/`, Phase 2)

New role + a thin orchestrator hook. Reads `fingerprint` → resolves the exact
upstream repo (product + version) → clones it (shallow, to a non-agent-visible
cache) → runs **Capability A's miner** over it → emits source leads tagged
`source: "analog-precise"`, `analog_repo: <org/repo@ref>`. LLM judgment is only
"which repo + ref is this fingerprint", nothing else; the mining is the
deterministic A path.

### Capability B2 — speculative analog agent (`agent/roles/`, Phase 3)

New role. Given sector/fingerprint, searches GitHub for same-niche OSS, reads
representative code, and produces a **methodology brief**: likely internal
model, ranked attack scenarios, hunt plans, and business-logic bypass
hypotheses. Output feeds the existing business-logic program + seeds class-only
`suspected` entries (never confirmed). This is inspiration, clearly tagged
`source: "analog-speculative"`, low `rank_boost`.

## What's left to the builder

- Exact ripgrep sink catalog contents per language/framework (seed from the
  `IMPACT_CLASSES` priority order + the existing hunt skills; start minimal:
  Node/JS + Java since Elastic/Kibana + Juice Shop cover both).
- The gated-route detection heuristic's precise regex set (feature-flag idioms
  vary; start with `if (config.`, experimental-flag registries, and
  framework-specific route guards).
- The authz-gap "sibling has guard, this one doesn't" heuristic threshold.
- Exact line/seam numbers in `orchestrator.py` — re-located against `c186d0c`:
  `seed_surface` assembled at `:3046-3062` (fold source seed beside `js_seed`),
  passed at `:3071`; `run()` folds via `sd.add_surface` at `:1903-1904`; argparse
  at `:2739-2836` (add `--source-dir` + `--sandbox`); quota-demotion at `:~2478`;
  `_lead_outcome` at `:462`, `_next_unreachable` at `:547`; eval `assert_blackbox`
  at `run_eval.py:39`, clone at `:218`, `run_benchmark` at `:270`.
- The precise home of the `source_read` provenance flag (telemetry event vs run
  manifest) and how the eval reads it back for its assertion.
- Where the non-agent-visible clone cache lives (B1/B2).
- Whether `--sandbox` also suppresses the B2 methodology brief in a *non-eval*
  run (default: yes, for a pure blind number — my call, flagged for user).

## Phasing

- **Phase 1** — Capability A + `--sandbox` + grey-box eval arm. Deterministic,
  highest leverage, resolves the Elastic case. **This is the first merge.**
- **Phase 2** — Capability B1 (precise analog agent).
- **Phase 3** — Capability B2 (speculative analog + business-logic).

## Testing

- Unit: `source_miner` pure functions (fixtures with a gated route + an SSRF
  sink + an authz-gap route → expected surface items with evidence).
- Unit: `source_catalog_to_surface` shape parity with `catalog_to_surface`.
- Unit: reachability exemption — a `source_grounded` miss (1) does NOT increment
  the unreachable streak and (2) does NOT trigger the host quota demotion; a
  normal miss still does both.
- Unit: sub-type routing — a reachable-once-pointed lead stays a normal worklist
  lead (normal promotion path); a config-gated-off lead is tagged for the
  hypotheses bucket and never reaches `("confirmed", ...)`.
- Unit: provenance — `source_read` is false under `--sandbox` (no resolution) and
  true when the miner reads a fixture.
- Integration (`--mock`): `_source_seed_surface` folds into `seed_surface`,
  dedups against crawl/js seeds, survives to `run()` worklist.
- Eval: black-box arm with `--sandbox` asserts `source_read == false` and
  reproduces the current baseline unchanged; grey-box arm asserts
  `source_read == true` and reports a non-zero source-lead count on a fixture.

## Safety

Unchanged three-layer model holds. Source reading adds no new target traffic.
Every emitted lead URL still passes the pre-dispatch scope gate and post-PoC
audit. `--sandbox` + `assert_blackbox` jointly guarantee the black-box baseline
is never read-contaminated.
