# amaterasu — External Projects Integration Design

**Date:** 2026-06-26
**Status:** Approved design, ready for implementation planning
**Topic:** Incorporate the best of four sibling projects (`recon-skills`, `leaklens`, `Arsenal`, `hexstrike-ai`) into amaterasu — additively, without overwriting existing coverage.

---

## 1. Goal

amaterasu already fuses tooling, workflows, and skills into one impact-first hunt
pipeline. Four sibling projects in `bug-bounty/` hold material amaterasu does not
yet have. This spec defines **exactly what to extract from each, where it lands in
amaterasu's layout, and the order to do it.**

The four sources:

| Project | License | Type | Core value to amaterasu |
|---|---|---|---|
| `recon-skills` | MIT | 144 markdown hunt/recon skills + 48 scripts, field-validated on 600+ targets | vuln-class skills amaterasu lacks (WordPress, Firebase/Supabase, framework deep-dives, enterprise appliances), methodology meta, sector intel |
| `leaklens` | Apache-2.0 | Go binary — web-aware secrets + JS-intelligence scanner | drop-in arsenal tool: source-map recovery, JS endpoint/subdomain/cloud-URL/dep-confusion intel |
| `Arsenal` (ARS3NAL) | **GPL-3.0** | Local web app — curated payloads, GTFOBins, checklists, CyberChef | corpus only (payloads/checklists), pulled from upstreams; UI irrelevant to an agent |
| `hexstrike-ai` | MIT | 717KB MCP server — 150+ tools, own agents, decision engine | cherry-picked tool wrappers, a CVE-matcher concept, tool-selection heuristics |

---

## 2. Guiding Rule (NON-NEGOTIABLE — applies to all four)

**Additive only. Never overwrite an existing amaterasu skill, tool, or doc.**

For every extraction candidate, run a gap-check against amaterasu's current
coverage and classify it:

- **NEW** — amaterasu has no equivalent → create a new skill / tool-card / RAG source.
- **ENRICH** — amaterasu has a thinner version → **append** a clearly-marked
  section (e.g. `## Field techniques (bb context)`) to the existing skill. Do not
  edit or remove existing content.
- **REDUNDANT** — amaterasu already covers it as well or better → drop.

The spec's implementation MUST produce a per-project comparison table
(candidate → existing amaterasu asset → classification → action) before any file
is written. That table is the audit trail and the YAGNI gate.

amaterasu's design philosophy still governs: **deterministic code wherever
possible**, LLM only where judgment is unavoidable, all external deps injectable
so `--mock`/tests stay honest. Extracted scripts/heuristics become deterministic
code; extracted prose becomes skills or RAG corpus.

---

## 3. Per-Project Integration

### 3.A `recon-skills` (MIT) — four lanes

#### Lane A1 — Gap-fill hunt skills → `arsenal/skills/<name>/SKILL.md`

amaterasu has zero coverage of these and they are high bug-bounty value. Each
becomes a NEW skill (one dir, `SKILL.md`), then indexed into RAG via the existing
skill-ingest path and symlinked by `plugin/assemble.py` like the other 55.

Confirmed-NEW candidates (subject to gap-check confirmation at build time):

- **WordPress stack** (amaterasu has none): `hunt-wordpress`, `xmlrpc-exploitation`,
  `wp-plugin-cve-hunt`, `cors-credential-wordpress`
- **BaaS**: `hunt-firebase`, `hunt-supabase` (source: `recon/firebase-supabase-attack`, `redteam/hunt-firebase`, `redteam/hunt-supabase`)
- **gRPC**: `hunt-grpc`
- **DOM-specific**: `hunt-dom` (only if materially beyond amaterasu `xss-hunting`)
- **Source leaks**: `hunt-source-leak` / `recon/source-leak-hunt` (only if beyond `recon-leak-hunting`)

#### Lane A2 — ENRICH existing skills (append-only, no overwrite)

Append a `## Field techniques (bb context)` section to the named existing skill:

- `framework-specific-hunting` ← `hunt-nextjs`, `hunt-laravel`, `hunt-springboot`,
  `hunt-aspnet`, `hunt-nodejs`
- `enterprise-appliance-attack` ← `vmware-vcenter-attack`, `exchange-owa-attack`,
  `zimbra-attack`, `okta-attack`, `m365-entra-attack`, `enterprise-vpn-attack`,
  `hunt-sharepoint`
- `cloud-attack` ← `hunt-cicd`, `hunt-k8s`, `cloud-iam-deep`
- `jwt`/`auth-bypass`/`oauth-saml-sso` ← `recon/jwt-attack`, `hunt-oauth`, `hunt-saml` (ENRICH only where deeper)

#### Lane A3 — Methodology meta → new RAG source

Create `knowledge-base/recon-skills-meta/` and ingest via `rag/build ingest` as a
new source (alongside `bugbountydaily` and `watchstack-cve`). Content:

- `meta/attack-patterns-reference` (P-01..P-25, WP-01..WP-18, CORS V1..V8)
- `meta/google-dorks-catalog` (100+ dork patterns)
- `meta/pentest-playbook`, `meta/recon-playbook`
- `meta/cross-wave-delta-analysis` (NEW/REGRESSION/PERSISTENT diffing — informs `subdomain_monitor`/re-recon)
- `chains/cross-attack-chains`, `chains/wordpress-full-compromise`

This grounds RAG retrieval for the hunt/triage phases with field-tested patterns.

#### Lane A4 — Sector intel (conditional signal) + scripts → tools

- **Sector intel:** distill the ~25 `recon-*` sector skills into a deterministic
  lookup `sector → { typical stack, common vulns, top finding }`. Store as a data
  file (e.g. `agent/data/sector_baselines.yaml`). `fingerprint.py`/`triage.py`
  consult it when a program's context maps to a sector (e.g. dental-software
  program → pull dental-sector stack + vuln baseline as a triage signal). This is
  **conditional enrichment of triage, NOT a sweep/mass-recon mode.**
- **Scripts:** audit `recon-skills`' 48 executable scripts against
  `arsenal/tools.yaml`. Wrap only the scope-safe, non-redundant ones as
  tool-cards (candidates: CORS-variant tester, `system.multicall` xmlrpc probe,
  js-secrets extractor). Most may be REDUNDANT — gate via the comparison table.

### 3.B `leaklens` (Apache-2.0) — new arsenal tool

leaklens is a single self-contained Go binary. Integrate as a first-class arsenal
tool:

- Add `arsenal/tool-cards/leaklens.*` + a `tools.yaml` entry. Capability:
  web-aware secret scanning + JS intelligence (endpoints, source maps, cloud URLs,
  subdomains, dependencies, opt-in dependency-confusion).
- `runner.py` invokes the binary. Install path: add `go install
  github.com/dinosn/leaklens/cmd/leaklens@main` to the tool install step, OR bake
  into the Kali docker image — match however existing Go tools (httpx/katana) are
  provisioned.
- **Egress-aware:** must run behind `--egress proxy` like `httpx` (it makes
  outbound requests). Honor amaterasu's fail-closed egress gate.
- Wire into the `recon-leak-hunting` skill and the recon phase. Its JS-intel
  output (discovered endpoints/subdomains) **feeds back into the recon surface**
  for ranking. Strictly additive over amaterasu's current JS-mining.

### 3.C `Arsenal` / ARS3NAL (GPL-3.0) — corpus only, LOW priority

The web UI is irrelevant to an autonomous agent. **GPL-3.0 forbids vendoring its
code into amaterasu.** Extract DATA only, sourced from original upstreams to keep
amaterasu's code license-clean:

- **Curated payloads** (PayloadsAllTheThings-derived, MIT) → ENRICH
  `payloads-waf-bypass` + optionally a RAG payload corpus. Source from
  PayloadsAllTheThings upstream directly, **not** Arsenal's GPL DB.
- **Operational checklists** (Arsenal-original, GPL) → inspiration only. Write
  amaterasu's own "verification" enrichments; do not copy verbatim.
- **GTFOBins** (GPL-3.0) → optional separate gitignored/regenerable RAG ref
  pulled from the GTFOBins upstream repo (mirrors how `knowledge-base/` is already
  treated as regenerable corpora), keeping amaterasu's tracked code GPL-clean.

This is the lowest-priority lane; deliver only if lanes A/B/D land cleanly.

### 3.D `hexstrike-ai` (MIT) — cherry-pick into amaterasu's own architecture

Do **not** absorb the framework. Mine three things, port into amaterasu's
existing structure with MIT attribution:

- **Tool wrappers:** diff its 150+ tool integrations against `arsenal/tools.yaml`;
  port only the genuinely-missing, scope-safe ones as amaterasu tool-cards.
- **CVE matcher:** amaterasu has the B2 watchstack-cve corpus but no matcher.
  Borrow hexstrike's CVE-intelligence *concept* → build a **deterministic**
  `fingerprint → known-CVE` matcher over the B2 corpus, run during triage to
  raise context-CVE candidates. Code, not an LLM agent.
- **Decision/param heuristics:** study its tool-selection + parameter-optimization
  logic → port the useful heuristics as deterministic rules into `dispatch.py` /
  `triage.py` tool-mapping. NOT the decision engine, agent loop, visual engine, or
  MCP server.

Explicitly OUT: hexstrike's agent runtime, dashboards, and its MCP server.

---

## 4. Sequencing

1. **leaklens** as an arsenal tool — self-contained, Apache, fastest concrete value.
2. **recon-skills lanes A1–A3** — new hunt skills + ENRICH + methodology→RAG (the
   biggest knowledge win).
3. **recon-skills lane A4** — sector-intel lookup + script→tool wraps.
4. **hexstrike-ai cherry-pick** — tool wrappers + CVE matcher + heuristics.
5. **Arsenal corpus** — license-careful, lowest priority.

Each numbered item is independently shippable and gets its own implementation
plan. Item 1 is the recommended first plan.

---

## 5. Layout Impact (where new things land)

- `arsenal/skills/<name>/SKILL.md` — new hunt skills (Lane A1), with a
  `source:`/attribution line in frontmatter.
- existing `arsenal/skills/*/SKILL.md` — appended `## Field techniques (bb context)`
  sections (Lanes A2, C-payloads).
- `knowledge-base/recon-skills-meta/` — new RAG source (Lane A3); gitignored/
  regenerable, ingested by `rag/build ingest`.
- `arsenal/tools.yaml` + `arsenal/tool-cards/` — leaklens (B), wrapped scripts
  (A4), hexstrike tool wrappers (D).
- `agent/data/sector_baselines.yaml` — sector→stack/vuln lookup (A4), consumed by
  `fingerprint.py`/`triage.py`.
- `agent/` — deterministic CVE matcher over B2 corpus (D); triage/dispatch
  heuristic tweaks (D).
- `knowledge-base/gtfobins-ref/` (optional) — regenerable GPL ref (C).

No changes to: scope gate, blackboard, egress mesh core, provider layer, phase
machine contract.

---

## 6. Cross-Cutting Requirements

- **Gap-check table per project** produced before writing files — the YAGNI gate.
- **Attribution:** every ported skill/tool/corpus carries a source + license line.
- **Tests stay honest:** any new tool is injectable and exercised under `--mock`;
  new deterministic code (CVE matcher, sector lookup, heuristics) gets unit tests
  in the owning package's `tests/`.
- **Egress discipline:** any new tool that makes outbound requests honors the
  fail-closed `--egress` gate.
- **License resolution deferred:** amaterasu's own `LICENSE`/`LICENSE.md` are
  currently empty. Per user, license/attribution finalization is handled later;
  it does **not** block design or planning, but MUST be resolved before any GPL
  (Arsenal/GTFOBins) data is committed.

---

## 7. Explicitly Out of Scope

- Overwriting or rewriting any existing amaterasu skill.
- recon-skills' SMB mass-sweep / sector-sweep *workflow* (only the distilled
  sector *intel* is taken — §3.A Lane A4).
- hexstrike-ai's agent runtime, decision engine, dashboards, and MCP server.
- Arsenal's web UI, command builder, CyberChef embed, reverse-shell generator UI.
- Any non-deterministic/LLM reimplementation of work that can be deterministic.
