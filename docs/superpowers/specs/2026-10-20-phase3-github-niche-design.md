# Phase 3 — GitHub Niche-Analog Search (SAFE, unauth) — Design

**Date:** 2026-10-20
**Author:** amaterasu-9c (user: "vamos de fase 3 com github")
**Branch:** `feat/phase3-github-niche`
**Status:** design — awaiting build
**Builds on:** reduced Phase 3 (`agent/analog_strategist.py`), Phase 2
(`agent/analog_clone.py`), Phase 1 miner (`agent/source_miner.py`).

## Intent & Why

The reduced Phase 3 reasons only over source already in hand (own-source /
precise analog). For a **bespoke target with no precise analog**, there is no
source to ground the strategist. This adds the originally-deferred capability:
search GitHub for same-niche open-source projects, clone the top few, mine them,
and feed that mined source into the strategist's brief — so the methodology +
business-logic hypotheses are grounded in real same-niche code, not just the
fingerprint + sector.

## The safety decision (user-approved)

The deferred variant was unsafe because an authenticated search needs a PAT, and
sending a PAT through the rotating VPNGate egress exit leaks the credential (ROE).
**User chose: UNAUTHENTICATED search over the egress proxy — no token at all.**
So there is zero credential to leak; the only outbound is an anonymous GitHub
repo-search + shallow clones, all through the egress proxy (IP cover), fail-open
on the unauth rate limit. No PAT path is built.

## Goals

1. `agent/analog_search.py:search_niche(fp, sector, *, k, api_fn, egress,
   loopback_fn) -> list[AnalogRef]` — derive query terms from `fp` tech + the
   detected sector, hit the **unauthenticated** GitHub repo-search API over the
   egress proxy, rank by stars, return the top-K `{org_repo, ref}` (ref = the
   repo's default branch). Fail-open → `[]`.
2. `niche_source_summary(...)` — clone (Phase-2 `clone_analog`) + mine (Phase-1
   `mine_source`) the top-K and return a compact digest string.
3. Wire into the Phase-3 strategist block: when the host has **no own-source /
   precise-analog leads** (the bespoke case), build `_summary` from the niche
   digest so the strategist reasons over real same-niche code.

## Non-Goals / Anti-Goals

- **No PAT, no auth, no token anywhere.** Unauth only (user decision). A future
  authed path would require the trusted `direct` tier, not this.
- **No phantom-route flood.** Niche-mined routes/sinks feed the strategist
  SUMMARY ONLY — they are NOT added to `sd.state["surface"]` as per-route leads
  (they are a *different* project's routes; the review showed per-route emission
  floods the worklist and can't rank below recon-confirmed surface). The brief's
  `suspected`/`hypotheses` output remains the only thing that drives a hunt.
- **Bespoke-only + bounded.** Runs only when there's no precise analog/own-source
  to ground the brief; K bounded (default 3); one search + ≤K shallow clones per
  run; inherits the strategist block's gates (`not sandbox`, `not mock`, `"hunt"
  in phases`, one-call budget).
- **Never confirmed.** Output is still hypotheses + suspected signals through the
  normal hunt + 7-Q gate.

## Constraints (grounded in main @ `cfc3202`)

- Egress: unauth search + clones route through the egress proxy env
  (`AMATERASU_BROWSER_PROXY`, default `http://127.0.0.1:8888`, same as
  `clone_analog`/`js_api_miner`). Under `--egress off` + non-loopback → skip
  (fail-open). GitHub is a third party (not the target); the proxy covers the
  host IP.
- `clone_analog(ref={org_repo, ref}, ...)` already shallow-clones a given ref;
  a speculative clone passes `ref = default_branch` (a real branch) — no change
  needed (the v-prefix recovery is harmless on a branch name).
- `mine_source` / the strategist (`strategy_brief`/`apply_strategy_brief`) reused
  verbatim. The niche digest only changes the `_summary` the strategist reads.
- Unauth GitHub repo-search: ~10 req/min, no code-search — one `sort=stars`
  repo query per run is within budget; 403/empty → `[]` (fail-open).

## The How — decided

### `agent/analog_search.py`

- `search_niche(fp, sector, *, k=3, api_fn=_gh_repo_search, egress="proxy",
  loopback_fn=None) -> list[dict]`:
  1. `--egress off` + non-loopback → `[]`.
  2. Build a query from `fp["server"]["tech"]` tokens + the top sector keyword(s)
     (deterministic term derivation).
  3. `api_fn(query, egress=...)` → repo items; map to `{org_repo: full_name,
     ref: default_branch, stars}`; sort by stars desc; return top-K (drop the
     exact product already covered by the precise catalog if present).
  4. Any error → `[]`.
- `_gh_repo_search(query, *, egress)` — GET
  `https://api.github.com/search/repositories?q=<query>&sort=stars&per_page=<k>`
  over the proxy env (mirror `clone_analog`'s proxy injection), **no Authorization
  header**. JSON → items. Injectable so tests/`--mock` run offline.

### `niche_source_summary(fp, sector, host, *, cache_dir, egress, k, search_fn,
clone_fn, mine_fn, loopback_fn, elog) -> str`

search_niche → for each ref, `clone_analog` + `mine_source` → a compact digest:
`"<repo>: <path> [<class>] <file:line>; ..."` capped. Fail-open → `""`. Records a
`niche_search` telemetry event (repos found, leads digested).

### Orchestrator wiring (Phase-3 strategist block)

In the existing strategist block, after computing `_srcs` (own-source/precise):
if `_srcs` is empty (bespoke — nothing to ground on) AND not sandbox/mock, build
`_summary = niche_source_summary(...)` instead of the empty string. Everything
downstream (strategist brief → hypotheses + suspected) is unchanged. The niche
clones are the only new outbound; all over egress, unauth, fail-open. Reading a
niche analog is a source read → emit `source_read=True` provenance (consistent
with Phase 1/2; the `--sandbox` eval arm never reaches here).

## What's left to the builder

- Query-term derivation specifics (tech tokens + sector keyword map); start
  minimal, extend.
- Digest size cap + how many repos' worth to include.
- Whether to also skip when a precise analog WAS found (default: yes — precise
  source is authoritative; niche adds noise then).

## Testing

- Unit: `search_niche` with a fake `api_fn` — derives a query from tech+sector,
  ranks by stars, returns ≤K `{org_repo, ref}`; `--egress off`+non-loopback → `[]`;
  api error → `[]`; no Authorization header is ever constructed (assert the
  request builder sends none).
- Unit: `_gh_repo_search` builds the unauth URL + proxy env, no auth header.
- Unit: `niche_source_summary` with fakes — clones+mines top-K → a non-empty
  digest string; fail-open → `""`; never calls `sd.add_surface` (it returns a
  string only — structurally cannot add surface).
- Integration (`--mock`/no-hunt): the niche path is gated OFF (inherits the
  strategist block gates — regression guard for the mock-fold bug just fixed).

## Safety

Unauth (no credential), egress-proxy (IP cover) or skipped, bounded, fail-open.
Niche-mined routes never become target surface leads (summary-only) — no phantom
flood. Output is hypotheses + suspected, never confirmed. Inherits all Phase-3
gates incl. the not-mock / hunt-in-phases guards.

## Builder-check rulings (folded 2026-10-20)

- **#1 (HIGH):** niche is suppressed whenever a precise analog is catalog-RESOLVABLE
  (not merely when `_srcs` is non-empty) — a resolved-but-zero-yield precise analog
  is still authoritative, so no niche search fires then. Gate uses
  `analog_precise._pick_product(fp, resolve_repo)`.
- **#2 (MED):** `search_niche` hard-skips on `egress=="off"` for ANY run (incl.
  loopback) — a github clone/search is to a third party, so even a loopback target
  must never bare-IP github. Stricter than Phase 2's loopback carve-out.
- **#4 (LOW):** `_search_request` extracted + a test asserts NO Authorization header
  (the credential-safety invariant is now regression-guarded).
- **#3 (LOW) expectation:** unauth GitHub search over a shared/rotating egress exit
  is frequently 403-abuse-blocked, so in practice niche may degrade to a no-op on
  many runs. That is acceptable (fail-open → ""); the feature adds grounding WHEN it
  works and costs nothing when it doesn't.
