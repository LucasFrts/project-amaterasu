# Phase 2 — Precise Source-Analog Agent — Design

**Date:** 2026-10-19
**Author:** amaterasu-9c (Phase 2 of grey-box source hunting; approved by user)
**Branch:** `feat/phase2-analog-precise`
**Status:** design — awaiting build
**Builds on:** Phase 1 (`agent/source_miner.py`, merged `c2b1d2c`) and its design doc
`docs/superpowers/specs/2026-10-19-greybox-source-hunting-design.md`.

## Intent & Why

When amaterasu does NOT have the target's own source (closed SaaS), it often runs
a **known open-source product** we CAN read. The deterministic fingerprint already
names it: `fp["server"]["tech"]` + `fp["server"]["versions"]` (e.g. `kibana
9.5.5`). Phase 2 maps that to the **exact upstream repo + ref** (`elastic/kibana`
@ the matching tag), clones it, and mines it with the Phase-1 miner. This is the
same code the target runs, so the leads are high-confidence — it finds the
flag/opt-in/config-gated routes recon structurally cannot see (the a7 Elastic
case), without the operator hand-pointing `--source-dir`.

## Goals

1. **Deterministic product→repo map** (`(product, version) → org/repo@ref`), curated,
   covering the common bug-bounty targets amaterasu fingerprints (Kibana/Elastic,
   Discourse, GitLab, Grafana, Jenkins, WordPress, Keycloak, …). Version → git
   tag/ref via a small per-product rule.
2. **Analog clone** — shallow clone (`--depth 1 --branch <ref>`) of the resolved
   repo into a non-agent-visible cache, fetched **over the egress proxy** (host has
   NO VPN — cloning reveals the host IP otherwise).
3. **Mine the analog** with Phase-1 `mine_source` + `source_catalog_to_surface`,
   tagging items `source="analog-precise"`, `analog_repo="<org/repo@ref>"`; fold
   into the same `seed_surface` seam.
4. Always-on when the fingerprint resolves a known product (no opt-in flag, per
   the Phase-1 "always-on" decision); skipped under `--sandbox`; provenance
   `source_read=True` when an analog is read.

## Non-Goals / Anti-Goals

- **Not an LLM-first resolver.** The product→repo map is a deterministic catalog
  (CLAUDE.md: deterministic-first). An optional LLM fallback resolves only a
  product the catalog doesn't know, and only names a repo+ref (never mines,
  never confirms). A run with no catalog hit and no LLM simply produces no analog
  leads (fail-open).
- **Never auto-confirm.** Analog leads flow through the SAME Phase-1 machinery:
  reachable sub_type → normal promotion via a live PoC against the real target;
  gated_off → source-grounded hypothesis. The analog is *where to look*, the live
  target is still *what we promote*. The 7-Q gate is untouched.
- **No unpinned clone.** Always clone an exact ref; never default-branch HEAD (the
  target runs a specific version — HEAD would mine code the target doesn't run).
- **Anti-goal:** cloning over the bare host IP. A clone that can't route through
  egress is skipped (fail-open), not sent in the clear — same IP-cover rule as
  every other outbound.

## Constraints (grounded in main @ `c5f94e7`)

- Fingerprint shape: `fp["server"]["tech"]: list[str]`, `fp["server"]["versions"]:
  dict[product→version]` (`agent/fingerprint.py`; same shape `cve_match` consumes).
- Phase-1 miner interface: `mine_source(source_dir, *, scan_fn=None) -> {routes,
  sinks, authz_gaps}` and `source_catalog_to_surface(catalog, host, *, base_url)
  -> (surface_items, class_only)` (`agent/source_miner.py`). Reused verbatim.
- Seed seam: `_source_seed_surface` + the `crawl_seed` fold in `orchestrator.py`
  main (Phase 1). Phase 2 adds an analog seed built the same way and folded the
  same place; `run()` unions via `sd.add_surface` (dedup by (url,param,vuln_class)).
- Provenance: the Phase-1 `source_read` event already exists; reading an analog
  sets it True (the eval grey-box arm asserts it; the black-box/`--sandbox` arm
  skips analog resolution → stays False).
- Egress: outbound fetch goes through the egress proxy (`arsenal/egress`,
  `--egress proxy`); `git` honors `http(s)_proxy`. Under `--egress off` + non-
  loopback, skip the clone (no bare-IP fetch), same rule as js-catalog mining.
- No existing clone infra — net-new `agent/analog_clone.py`.

## The How — decided

### `agent/analog_catalog.py` (deterministic product→repo map)

`resolve_repo(product: str, version: str | None) -> AnalogRef | None` where
`AnalogRef = {org_repo: str, ref: str}`. A curated dict keyed by normalized
product name → `{repo, ref_template}`; `ref_template` turns a version into a tag
(e.g. `v{version}`, `{version}`, product-specific). Unknown product → None (→
optional LLM fallback, else no analog). Pure + table-driven; adding a product is
one dict entry.

### `agent/analog_clone.py` (egress-routed shallow clone + cache)

`clone_analog(ref: AnalogRef, *, cache_dir, run_fn=subprocess.run, egress="proxy")
-> Path | None`. Shallow `git clone --depth 1 --branch <ref.ref>
https://github.com/<org_repo>` into `cache_dir/<org>-<repo>-<ref>` (a
non-agent-visible path, NOT under `targets/` or the scope dir). Idempotent: an
existing clone dir is reused. Routes git through the egress proxy env
(`http(s)_proxy`); under `--egress off` + non-loopback returns None (skip).
Fail-open: any clone error returns None (hunt proceeds).

### `agent/analog_precise.py` (orchestrator-facing seam)

`analog_precise_surface(fp, host, *, base_url, sandbox, egress, cache_dir,
resolve_fn=..., clone_fn=..., mine_fn=..., convert_fn=..., llm_resolver=None,
elog=None) -> list[dict] | None`:
1. `--sandbox` → return None, provenance source_read stays as the seed path sets it.
2. From `fp["server"]["versions"]` (fallback `tech`), pick the top product; resolve
   via `analog_catalog.resolve_repo`; if None and `llm_resolver` given, ask it for a
   repo+ref (advice only).
3. `clone_analog` → local path (None → no analog leads).
4. `mine_source` + `source_catalog_to_surface(..., base_url=target base)`; retag
   each item `source="analog-precise"`, `analog_repo=<org/repo@ref>` (URLs still
   build against the REAL target base_url — the analog gives the route/sink shape,
   the live hunt hits the real host).
5. Return the surface items (class-only merged as in Phase 1 — deferred-wiring
   note from Phase 1 still applies).

### Orchestrator wiring

Beside the Phase-1 `_source_seed_surface` fold, add an analog seed built from the
apex host's fingerprint (available after the fingerprint phase). Fold into the
same `seed_surface`/`crawl_seed` assembly. Reuses the Phase-1 provenance event
(reading an analog = a source read). Optional `llm_resolver` uses `run_agent` with
a tiny `analog_resolver` role (names a repo+ref for an unknown product; advice
only) — off by default, deterministic catalog first.

### LLM role (optional, `agent/roles/analog_resolver.md`)

A minimal persona: "given this fingerprint (product + version + tech), name the
single exact upstream GitHub `org/repo` and the git ref/tag for this version, or
`none`. Do not mine, do not confirm." Used only as the catalog fallback.

## What's left to the builder

- Initial catalog contents (seed from the products amaterasu actually fingerprints
  + the bug-bounty-common OSS; Kibana/Elastic first — the grounding case).
- Cache dir location (default: `~/.amaterasu/analog-cache/`, gitignored, outside
  every agent-visible path; honor an env override).
- Per-product version→ref rule specifics (tag prefixes vary).
- Whether to mine more than the single top product when the fingerprint names
  several (default: top product only this phase; note multi-product as follow-up).

## Testing

- Unit: `resolve_repo` — known product+version → correct `org/repo@ref`; unknown →
  None; version→ref templating.
- Unit: `clone_analog` with a fake `run_fn` — builds the right `git clone --depth 1
  --branch` argv, reuses an existing cache dir, routes proxy env, returns None on
  error and under `--egress off`+non-loopback.
- Unit: `analog_precise_surface` with fakes — resolves→clones→mines→retags
  `source="analog-precise"` + `analog_repo`; `--sandbox` → None; unknown product +
  no llm_resolver → None; URLs build against the REAL target base, not the repo.
- Unit: analog leads keep `source_grounded`/`sub_type` so the Phase-1 exemption +
  hypotheses paths apply unchanged.
- Integration (`--mock`): the analog seed folds into `seed_surface` and dedups
  against Phase-1 source/js/crawl seeds.

## Safety

Reading a cloned analog adds no traffic to the target. The clone fetch is the only
new outbound and it routes through egress (IP cover) or is skipped. Emitted lead
URLs target the REAL host and still pass the scope gate + post-PoC audit. Analog
leads are never auto-confirmed (Phase-1 promotion rules).


## Builder-check revisions (folded 2026-10-19)

- **Seam corrected (#1):** the fingerprint is produced INSIDE `run()`, not before
  it, so the analog seed is built INSIDE the per-host hunt loop (after the host's
  `fingerprint` is set), folded via `sd.add_surface` right before the `seeded=`
  read — NOT at the Phase-1 main() `seed_surface` seam. Runs once per host
  (`_analog_done` guard), fail-open.
- **Phantom routes (#2):** analog `reachable` leads are concrete-path leads, so the
  existing per-lead `HUNT_LEAD_PROBE` GET already skips those that 404 on this
  deployment (base-path/x-pack-only routes) — no separate filter needed; budget is
  protected. `gated_off` analog leads still surface as hypotheses regardless.
- **Exemption (#3):** keyed on `sub_type=='gated_off'` (the P1 `_lead_is_exempt`
  fix), so a `reachable` analog phantom does NOT suppress the dead-host detector.
- **Egress clone (#4):** git routes through the CONNECT egress proxy (DNS tunnels,
  no host pre-resolution); `--egress off` + non-loopback skips. Clone is to github
  (third party), covered by the proxy.
- **Version recovery (#5):** `clone_analog` retries the v-prefix toggle on a
  branch-miss (`v9.5.5` <-> `9.5.5`); fuller ls-remote nearest-tag is a documented
  extension.
- **Product pick (#6):** first fingerprinted product with a catalog entry (the
  versions dict is unordered — not a blind 'top').
- **Always-on (#7):** analog runs on any non-sandbox run whose fingerprint resolves
  a catalog product; it IS a source read, so `source_read=True` provenance is
  emitted then (the black-box `--sandbox` arm skips it, staying False).
