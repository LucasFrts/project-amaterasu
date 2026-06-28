# amaterasu — recon-skills Lane-2 Completion (item 2: A2 jwt/oauth/saml enrich + A3 playbooks/chains)

**Date:** 2026-06-28
**Status:** Approved design, ready for implementation planning
**Topic:** Finish external-projects **item 2** (recon-skills lanes A2 + A3). The prior plan (`2026-06-27-recon-skills-extraction.md`) shipped the A1 hunt skills, three A2 enriches, two A3 reference skills, and the triage routing. This spec lands the **remaining** A2 enriches (jwt/oauth/saml) and the **remaining** A3 methodology meta (playbooks + chains), additively, with zero overlap on shipped work.
**Predecessor specs:** `2026-06-26-external-projects-integration-design.md` (§3.A lanes A2/A3, §2 the NON-NEGOTIABLE additive gap-check), `2026-06-27-recon-skills-extraction.md` (the established landing pattern this continues).

---

## 1. Goal

Close recon-skills lane 2. History (git + the prior plan's gap-check) confirms the
following are shipped and MUST NOT be re-done: A1 skills `wordpress/firebase/
supabase/grpc-hunting`; A2 enriches on `framework-specific-hunting`,
`enterprise-appliance-attack`, `cloud-attack`; A3 reference skills
`attack-patterns-reference`, `google-dorks-catalog`; the Task-5 `TRIAGE_TECH_RULES`
routing; the `arsenal/tests/test_recon_skills_extraction.py` harness with the
`_assert_new_skill` / `_REQUIRED_FM` helpers.

This spec adds, and only adds:
- **A2 enrich** field-technique sections to `oauth-saml-sso` and `auth-bypass`.
- **A3 three NEW reference skills**: `pentest-playbook`, `recon-playbook`,
  `cross-wave-delta-analysis`.
- **A3 two ENRICH appends** (the overlap pair): `cross-attack-chains` content into
  `attack-patterns-reference`; `wordpress-full-compromise` content into
  `wordpress-hunting`.

Sources (all present, recon-skills, **MIT**):

| amaterasu target | recon-skills source(s) |
|---|---|
| `oauth-saml-sso` (ENRICH) | `redteam/hunt-oauth`, `redteam/hunt-saml`, `auth/saml-sso-attack` |
| `auth-bypass` (ENRICH) | `recon/jwt-attack` |
| `pentest-playbook` (NEW) | `meta/pentest-playbook` |
| `recon-playbook` (NEW) | `meta/recon-playbook` |
| `cross-wave-delta-analysis` (NEW) | `cross-wave-delta-analysis/` |
| `attack-patterns-reference` (ENRICH) | `chains/cross-attack-chains` |
| `wordpress-hunting` (ENRICH) | `chains/wordpress-full-compromise` |

---

## 2. Guiding Rule (NON-NEGOTIABLE — from predecessor §2)

**Additive only. Never overwrite an existing amaterasu skill.** Every candidate is
classified by a gap-check against current coverage and the implementation MUST emit
the gap-check comparison table (candidate → existing asset → NEW/ENRICH/REDUNDANT →
action) BEFORE writing any file. ENRICH = append a clearly-marked section
(`## Field techniques (bb context)` for A2; `## Cross-attack chains (bb context)` /
appended `## Chains` rows for A3 overlap), never edit existing content.
REDUNDANT = drop. The bug-bounty framing governs: impact-first, copy-paste-runnable,
no sector-sweep/mass-recon workflow (that was item 3, dropped).

---

## 3. A2 — Enrich `oauth-saml-sso` and `auth-bypass`

Append `## Field techniques (bb context)` to each target, sourced + gap-checked so
only genuinely-new technique is added (both targets are already large — 27K/31K —
so the append must be additive, technique-level, not a rewrite).

- **`oauth-saml-sso`** ← `hunt-oauth` + `hunt-saml` + `saml-sso-attack`. Candidate
  techniques: OAuth `state`-fixation / account-link CSRF (capture state, replace
  code), open-redirect in `redirect_uri` → token theft, implicit-flow token leak;
  SAML signature-wrapping (XSW variants), comment-split URI reference, unsigned-
  assertion acceptance, ACS (`/saml/acs`, `/sso/saml`) probing. Append ONLY the
  subset the existing skill does not already cover (gap-check at build).
- **`auth-bypass`** ← `jwt-attack`. Candidate techniques: `alg:none`, HS256-with-
  RSA-public-key confusion, `kid` path/SQL injection, `jku`/`x5u` SSRF, weak-secret
  brute. Append only the new subset (gap-check at build).

Each appended section carries a `> Source: recon-skills/<path> (MIT)` attribution
line. No frontmatter change, no routing change (these skills are already routed).

---

## 4. A3 — Three NEW reference skills

Create `arsenal/skills/<name>/SKILL.md`, following the EXACT pattern the prior plan
used for `attack-patterns-reference` / `google-dorks-catalog`: reference skill,
`impact_tier: 3`, auto-ingested by `rag.build ingest`, reached via `rag_search`
(NOT deterministically routed — no `TRIAGE_TECH_RULES` change). Required frontmatter
(matches `_REQUIRED_FM`): `name` (== dir), `doc_id` (== name), `capability_id`
(== name), `category`, `vuln_class`, `impact_tier`, `description`, `sources` (list),
`tags: []`.

- **`pentest-playbook`** ← `meta/pentest-playbook`. A web-pentest method checklist
  (recon → fingerprint → auth → injection → chain), the "brute-force trap" and
  dork patterns, impact-first ordering. `vuln_class: recon`, `category: methodology`.
- **`recon-playbook`** ← `meta/recon-playbook` (the largest source, 764 lines —
  distil, don't dump). End-to-end recon method: subdomain/asset discovery, JS
  mining, tech fingerprinting heuristics, rate-limit/evasion notes, likelihood
  scoring. `vuln_class: recon`, `category: methodology`.
- **`cross-wave-delta-analysis`** ← `cross-wave-delta-analysis/`. The NEW/REGRESSION/
  PERSISTENT diffing method across recon waves (informs re-recon / subdomain
  monitoring conceptually — reference only, no code wiring). `vuln_class: recon`,
  `category: methodology`.

Distil each to amaterasu structure (`## When to use`, `## Method`, `## Patterns`,
`## Pitfalls`), bug-bounty framed, with a `sources:` attribution line. Reference
skills are knowledge for `rag_search`, not auto-spawned hunts.

---

## 5. A3 — Two ENRICH appends (the overlap pair)

Per the approved gap-check-append-or-drop decision, the two chain sources that
overlap shipped skills are appended to those skills, NOT made standalone:

- **`attack-patterns-reference`** ← `chains/cross-attack-chains`. Append a
  `## Cross-attack chains (bb context)` section with ONLY the multi-step chains not
  already in the pattern catalog (e.g. BF→RCE, CORS-exfiltration chains,
  CORS+open-registration+XMLRPC→full-compromise). Gap-check drops any chain already
  expressed as a P-/WP- pattern.
- **`wordpress-hunting`** ← `chains/wordpress-full-compromise`. The shipped skill
  already has a `## Chains` section (CORS+XMLRPC→RCE, open-reg→uploadFile→webshell).
  Append only the NET-NEW chain steps (e.g. CORS user-enum → phishing-page
  generation → upload→RCE verification) under a clearly-marked appended block; drop
  anything already present.

Both appends are pure additions with a `> Source: recon-skills/<path> (MIT)` line.

---

## 6. Cross-Cutting Requirements

- **Gap-check table FIRST** (§2) — emitted before any file write; the YAGNI gate.
- **Attribution** — every new skill `sources:` + every enrich block a source line;
  recon-skills (MIT) already credited in the repo `NOTICE`.
- **No routing/code change** — A2 enrich appends to already-routed skills; A3
  reference skills ride `rag_search`. No `personas.TRIAGE_TECH_RULES`,
  `skill_dir_for`, `orchestrator`, or other code edits.
- **RAG ingestable** — new skills carry the full `_REQUIRED_FM` frontmatter so
  `rag.build ingest` indexes them; a test asserts ingestability (frontmatter parse),
  mirroring the prior plan (no live-model dependency in the test).
- **Bug-bounty framing, no sector-sweep** — distil method/chains; exclude the
  mass-recon/sector workflow (item 3, dropped).

---

## 7. Testing

Extend `arsenal/tests/test_recon_skills_extraction.py` (do not create a new file):

- For each NEW skill (`pentest-playbook`, `recon-playbook`,
  `cross-wave-delta-analysis`): `_assert_new_skill(name, expect_tier=3)` — exists,
  parses, carries all `_REQUIRED_FM` keys, `impact_tier==3`, min length.
- For each ENRICH target (`oauth-saml-sso`, `auth-bypass`,
  `attack-patterns-reference`, `wordpress-hunting`): assert the new appended section
  header is present AND a pre-existing marker from the original skill is STILL
  present (proves append-only, no overwrite).
- A frontmatter-ingestability assertion for the new skills (same approach the prior
  plan used — parse, not a live RAG call).
- Run from INSIDE the repo: `python3 -m pytest arsenal/tests/test_recon_skills_extraction.py`.

---

## 8. File Structure

| File | Responsibility | Action |
|---|---|---|
| `arsenal/skills/pentest-playbook/SKILL.md` | pentest method reference | Create |
| `arsenal/skills/recon-playbook/SKILL.md` | recon method reference | Create |
| `arsenal/skills/cross-wave-delta-analysis/SKILL.md` | wave-diff method reference | Create |
| `arsenal/skills/oauth-saml-sso/SKILL.md` | OAuth/SAML field techniques | Modify (append) |
| `arsenal/skills/auth-bypass/SKILL.md` | JWT field techniques | Modify (append) |
| `arsenal/skills/attack-patterns-reference/SKILL.md` | cross-attack chains | Modify (append) |
| `arsenal/skills/wordpress-hunting/SKILL.md` | WP full-compromise chain steps | Modify (append) |
| `arsenal/tests/test_recon_skills_extraction.py` | new-skill + enrich-append assertions | Modify |

---

## 9. Explicitly Out of Scope

- Re-doing any shipped skill/enrich (A1, the three prior A2 enriches, the two prior
  A3 reference skills, the routing).
- A standalone `cross-attack-chains` or `wordpress-full-compromise` skill (overlap
  pair is ENRICH, not new — §5).
- The `knowledge-base/recon-skills-meta/` RAG-source-dir alternative (superseded by
  the as-skills pattern).
- jwt as a standalone skill (no such target exists; jwt content enriches
  `auth-bypass`).
- Item-3 sector scripts (dropped), item-4 hexstrike tool wrappers, item-5 Arsenal
  corpus — separate backlog items.
- Any code/routing change; any GPL data.
