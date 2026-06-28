# recon-skills Lane-2 Completion Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Land the remaining recon-skills lane-2 content additively: A2 field-technique enriches for `oauth-saml-sso` + `auth-bypass`, three NEW A3 reference skills (`pentest-playbook`, `recon-playbook`, `cross-wave-delta-analysis`), and two A3 chain enriches (`attack-patterns-reference`, `wordpress-hunting`).

**Architecture:** Pure content + tests — NO code/routing change. New A3 skills follow the shipped reference-skill pattern (`attack-patterns-reference`/`google-dorks-catalog`): `arsenal/skills/<name>/SKILL.md`, `impact_tier: 3`, full `_REQUIRED_FM` frontmatter so `rag.build ingest` indexes them and they're reached via `rag_search` (no `TRIAGE_TECH_RULES` wiring). ENRICH tasks append a clearly-marked section to an existing skill, never editing prior content. Every task is guarded by `arsenal/tests/test_recon_skills_extraction.py` (the existing harness: `_assert_new_skill(name, expect_tier, min_chars)` + `_REQUIRED_FM`).

**Tech Stack:** Markdown skills, Python 3 / pytest, `amaterasu.rag.ingest.parse_md`, recon-skills sources (sibling repo, MIT).

## Global Constraints

- **Additive only — never overwrite (predecessor §2).** ENRICH = append a marked section; the test asserts BOTH the new section AND a pre-existing marker survive. New skills only where none exists. (spec §2)
- **Gap-check is binding.** The table below is the YAGNI gate; only its rows are in scope. ENRICH appends only the technique/chains NOT already covered in the target — drop redundant lines (judged at build against the actual target file). (spec §2, §3, §5)
- **No code/routing change.** No `personas.py`, `orchestrator.py`, `config.py` edits. A2 targets are already routed; A3 reference skills ride `rag_search`. (spec §6)
- **Frontmatter schema (new skills).** Must carry every `_REQUIRED_FM` key: `name` (== dir), `doc_id` (== name), `capability_id` (== name), `category`, `vuln_class`, `impact_tier`, `description`, `sources` (list), `tags: []`. (arsenal/tests harness)
- **Reference skills are tier 3, `vuln_class: recon`, rag_search-reached** (not auto-spawned). (spec §4)
- **Bug-bounty framing; no sector-sweep/mass-recon workflow** (item 3, dropped). (spec §2, §9)
- **Attribution.** Each new skill `sources:` list + each enrich block a `> Source: recon-skills/<path> (MIT)` line. recon-skills (MIT) already in repo `NOTICE`. (spec §6)
- **Tests run INSIDE the repo:** `python3 -m pytest arsenal/tests/test_recon_skills_extraction.py` (conftest roots imports). (CLAUDE.md)
- **Do NOT re-do shipped work:** wordpress/firebase/supabase/grpc-hunting, the framework/enterprise/cloud enriches, attack-patterns-reference/google-dorks-catalog, the Task-5 routing — all already merged. (history-verified)

## Gap-Check Table (binding — produced before any file write, per spec §2)

| recon-skills source | amaterasu target | Classification | Action |
|---|---|---|---|
| `meta/pentest-playbook` | (none) | **NEW** | Task 1 → new reference skill `pentest-playbook` |
| `meta/recon-playbook` | (none) | **NEW** | Task 2 → new reference skill `recon-playbook` |
| `cross-wave-delta-analysis/` | (none) | **NEW** | Task 3 → new reference skill `cross-wave-delta-analysis` |
| `redteam/hunt-oauth` + `redteam/hunt-saml` + `auth/saml-sso-attack` | `oauth-saml-sso` (27K) | **ENRICH** | Task 4 → append `## Field techniques (bb context)`, only net-new technique |
| `recon/jwt-attack` | `auth-bypass` (31K) | **ENRICH** | Task 4 → append `## Field techniques (bb context)`, only net-new technique |
| `chains/cross-attack-chains` | `attack-patterns-reference` | **ENRICH** | Task 5 → append `## Cross-attack chains (bb context)`, only chains not already a P-/WP- pattern |
| `chains/wordpress-full-compromise` | `wordpress-hunting` (has `## Chains`) | **ENRICH** | Task 5 → append net-new chain steps; drop dup |
| `meta/attack-patterns-reference`, `meta/google-dorks-catalog` | shipped | **REDUNDANT** | none (already merged) |
| sector scripts, mass-recon workflow | — | **OUT** | none (item 3, dropped) |

---

## File Structure

| File | Responsibility | Action |
|---|---|---|
| `arsenal/skills/pentest-playbook/SKILL.md` | pentest method reference | Create (Task 1) |
| `arsenal/skills/recon-playbook/SKILL.md` | recon method reference | Create (Task 2) |
| `arsenal/skills/cross-wave-delta-analysis/SKILL.md` | wave-diff method reference | Create (Task 3) |
| `arsenal/skills/oauth-saml-sso/SKILL.md` | OAuth/SAML field techniques | Modify/append (Task 4) |
| `arsenal/skills/auth-bypass/SKILL.md` | JWT field techniques | Modify/append (Task 4) |
| `arsenal/skills/attack-patterns-reference/SKILL.md` | cross-attack chains | Modify/append (Task 5) |
| `arsenal/skills/wordpress-hunting/SKILL.md` | WP full-compromise chain steps | Modify/append (Task 5) |
| `arsenal/tests/test_recon_skills_extraction.py` | new-skill + enrich-append assertions | Modify (every task) |

---

## Task 1: NEW reference skill `pentest-playbook`

**Files:**
- Create: `arsenal/skills/pentest-playbook/SKILL.md`
- Test: `arsenal/tests/test_recon_skills_extraction.py`
- Source: `recon-skills/meta/pentest-playbook/SKILL.md` (read it first)

**Interfaces:**
- Consumes: existing `_assert_new_skill(name, expect_tier, min_chars=1800)` helper.
- Produces: `arsenal/skills/pentest-playbook/SKILL.md` (`impact_tier: 3`), retrievable by `rag_search`. No routing.

- [ ] **Step 1: Write the failing test**

Add to `arsenal/tests/test_recon_skills_extraction.py`:

```python
def test_pentest_playbook_new_reference_skill():
    _assert_new_skill("pentest-playbook", expect_tier=3, min_chars=1200)
```

- [ ] **Step 2: Run it to verify it fails**

Run: `python3 -m pytest arsenal/tests/test_recon_skills_extraction.py -k pentest_playbook -v`
Expected: FAIL — skill dir/file does not exist.

- [ ] **Step 3: Create the skill**

Read `recon-skills/meta/pentest-playbook/SKILL.md`. Create `arsenal/skills/pentest-playbook/SKILL.md` with EXACTLY this frontmatter:

```markdown
---
name: pentest-playbook
description: "Impact-first web-pentest method checklist — recon → fingerprint → auth → injection → chaining, with the high-yield checks per stage and the common false-positive traps. Use via rag_search when planning a hunt's order of operations or deciding what to test next on a surface."
capability_id: pentest-playbook
doc_id: pentest-playbook
category: methodology
vuln_class: recon
impact_tier: 3
sources:
  - recon-skills/meta/pentest-playbook
tags: []
---
```

Then a distilled body (bug-bounty framed, copy-paste-usable where the source has commands) in this structure:
`# Pentest Playbook` (1-line intro) · `## When to use` (rag_search during hunt planning) · `## Method (impact-ordered stages)` (the stage checklist from the source) · `## High-yield checks` (the dork/secret/brute patterns) · `## Pitfalls` (e.g. "the brute-force trap"). Distil — do not dump the source verbatim; keep it a lookup-grade reference. Body ≥ 1200 chars. End with: `> Source: recon-skills/meta/pentest-playbook (MIT)`.

- [ ] **Step 4: Run the test to verify it passes**

Run: `python3 -m pytest arsenal/tests/test_recon_skills_extraction.py -k pentest_playbook -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add arsenal/skills/pentest-playbook/SKILL.md arsenal/tests/test_recon_skills_extraction.py
git commit -m "feat(skills): pentest-playbook reference skill (recon-skills A3)"
```

---

## Task 2: NEW reference skill `recon-playbook`

**Files:**
- Create: `arsenal/skills/recon-playbook/SKILL.md`
- Test: `arsenal/tests/test_recon_skills_extraction.py`
- Source: `recon-skills/meta/recon-playbook/SKILL.md` (764 lines — DISTIL, do not dump)

**Interfaces:**
- Consumes: `_assert_new_skill`.
- Produces: `arsenal/skills/recon-playbook/SKILL.md` (`impact_tier: 3`).

- [ ] **Step 1: Write the failing test**

```python
def test_recon_playbook_new_reference_skill():
    _assert_new_skill("recon-playbook", expect_tier=3, min_chars=1500)
```

- [ ] **Step 2: Run it to verify it fails**

Run: `python3 -m pytest arsenal/tests/test_recon_skills_extraction.py -k recon_playbook -v`
Expected: FAIL — does not exist.

- [ ] **Step 3: Create the skill**

Read `recon-skills/meta/recon-playbook/SKILL.md`. Create `arsenal/skills/recon-playbook/SKILL.md` with this frontmatter:

```markdown
---
name: recon-playbook
description: "End-to-end web recon method — subdomain/asset discovery, JS mining, tech fingerprinting heuristics, rate-limit/evasion notes, and likelihood scoring to prioritise targets. Use via rag_search when mapping a new target's attack surface or deciding which assets are worth deep hunting."
capability_id: recon-playbook
doc_id: recon-playbook
category: recon
vuln_class: recon
impact_tier: 3
sources:
  - recon-skills/meta/recon-playbook
tags: []
---
```

Distilled body (the source is large — keep only the reusable method, not target-specific logs): `# Recon Playbook` · `## When to use` · `## Discovery` (subdomain/asset/JS-mining steps) · `## Fingerprinting heuristics` · `## Prioritisation` (likelihood scoring) · `## Rate-limit & evasion notes` · `## Pitfalls`. Body ≥ 1500 chars. End with: `> Source: recon-skills/meta/recon-playbook (MIT)`.

- [ ] **Step 4: Run the test to verify it passes**

Run: `python3 -m pytest arsenal/tests/test_recon_skills_extraction.py -k recon_playbook -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add arsenal/skills/recon-playbook/SKILL.md arsenal/tests/test_recon_skills_extraction.py
git commit -m "feat(skills): recon-playbook reference skill (recon-skills A3)"
```

---

## Task 3: NEW reference skill `cross-wave-delta-analysis`

**Files:**
- Create: `arsenal/skills/cross-wave-delta-analysis/SKILL.md`
- Test: `arsenal/tests/test_recon_skills_extraction.py`
- Source: `recon-skills/cross-wave-delta-analysis/SKILL.md`

**Interfaces:**
- Consumes: `_assert_new_skill`.
- Produces: `arsenal/skills/cross-wave-delta-analysis/SKILL.md` (`impact_tier: 3`).

- [ ] **Step 1: Write the failing test**

```python
def test_cross_wave_delta_analysis_new_reference_skill():
    _assert_new_skill("cross-wave-delta-analysis", expect_tier=3, min_chars=1200)
```

- [ ] **Step 2: Run it to verify it fails**

Run: `python3 -m pytest arsenal/tests/test_recon_skills_extraction.py -k cross_wave_delta -v`
Expected: FAIL — does not exist.

- [ ] **Step 3: Create the skill**

Read `recon-skills/cross-wave-delta-analysis/SKILL.md`. Create the skill with this frontmatter:

```markdown
---
name: cross-wave-delta-analysis
description: "Method for diffing recon waves — classify each asset/finding as NEW, REGRESSION (reappeared after being fixed), or PERSISTENT, to focus re-recon and catch reintroduced bugs. Use via rag_search when re-scanning a target you've hunted before or interpreting subdomain-monitor output."
capability_id: cross-wave-delta-analysis
doc_id: cross-wave-delta-analysis
category: methodology
vuln_class: recon
impact_tier: 3
sources:
  - recon-skills/cross-wave-delta-analysis
tags: []
---
```

Distilled body: `# Cross-Wave Delta Analysis` · `## When to use` · `## Delta classes` (NEW / REGRESSION / PERSISTENT — definitions + why each matters) · `## Method` (how to diff two waves) · `## What to act on first` (regressions = high-signal). Reference only — no code wiring claimed. Body ≥ 1200 chars. End with: `> Source: recon-skills/cross-wave-delta-analysis (MIT)`.

- [ ] **Step 4: Run the test to verify it passes**

Run: `python3 -m pytest arsenal/tests/test_recon_skills_extraction.py -k cross_wave_delta -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add arsenal/skills/cross-wave-delta-analysis/SKILL.md arsenal/tests/test_recon_skills_extraction.py
git commit -m "feat(skills): cross-wave-delta-analysis reference skill (recon-skills A3)"
```

---

## Task 4: ENRICH `oauth-saml-sso` + `auth-bypass` (A2 field techniques, append-only)

**Files:**
- Modify (append): `arsenal/skills/oauth-saml-sso/SKILL.md`, `arsenal/skills/auth-bypass/SKILL.md`
- Test: `arsenal/tests/test_recon_skills_extraction.py`
- Sources: `recon-skills/redteam/hunt-oauth`, `recon-skills/redteam/hunt-saml`, `recon-skills/auth/saml-sso-attack` (→ oauth-saml-sso); `recon-skills/recon/jwt-attack` (→ auth-bypass)

**Interfaces:**
- Consumes: nothing new (markdown append).
- Produces: each target skill gains a trailing `## Field techniques (bb context)` section; all prior content intact.

- [ ] **Step 1: Write the failing tests**

Add a small append-only assertion helper (if not already present) and two tests:

```python
def _assert_enriched(name: str, new_section: str, preserved_marker: str):
    path = ARSENAL_SKILLS / name / "SKILL.md"
    text = path.read_text(encoding="utf-8")
    assert new_section in text, f"{name}: missing appended section {new_section!r}"
    assert preserved_marker in text, f"{name}: pre-existing content {preserved_marker!r} was clobbered"


def test_oauth_saml_sso_enriched_append_only():
    _assert_enriched("oauth-saml-sso", "## Field techniques (bb context)", "name: oauth-saml-sso")


def test_auth_bypass_enriched_append_only():
    _assert_enriched("auth-bypass", "## Field techniques (bb context)", "name: auth-bypass")
```

> If `ARSENAL_SKILLS` isn't already imported at the top of the test file, it is (`from amaterasu.rag.config import ARSENAL_SKILLS`) — reuse it.

- [ ] **Step 2: Run them to verify they fail**

Run: `python3 -m pytest arsenal/tests/test_recon_skills_extraction.py -k "oauth_saml_sso_enriched or auth_bypass_enriched" -v`
Expected: FAIL — the `## Field techniques (bb context)` section is absent in both.

- [ ] **Step 3: Append the enrich sections (gap-checked)**

Read the current `arsenal/skills/oauth-saml-sso/SKILL.md` AND the three OAuth/SAML sources. Read `arsenal/skills/auth-bypass/SKILL.md` AND `recon-skills/recon/jwt-attack`. GAP-CHECK: list, per target, which source techniques are NOT already in the target; append ONLY those. Do not touch any existing line.

Append to the END of `arsenal/skills/oauth-saml-sso/SKILL.md`:

```markdown

## Field techniques (bb context)

> Source: recon-skills/redteam/hunt-oauth + redteam/hunt-saml + auth/saml-sso-attack (MIT)

[Only the net-new techniques after gap-check, e.g.: OAuth `state` fixation /
account-link CSRF (capture state, swap code); open-redirect in `redirect_uri` →
auth-code/token theft; implicit-flow token leak via Referer/history; SAML XSW
signature-wrapping variants; comment-split URI reference; unsigned-assertion
acceptance; ACS endpoint discovery (`/saml/acs`, `/sso/saml`, `/auth/saml/callback`).
Each as a short "signal → test → impact" bullet, copy-paste curl where the source
provides it.]
```

Append to the END of `arsenal/skills/auth-bypass/SKILL.md`:

```markdown

## Field techniques (bb context)

> Source: recon-skills/recon/jwt-attack (MIT)

[Only the net-new JWT techniques after gap-check, e.g.: `alg:none` acceptance;
HS256-signed-with-RSA-public-key confusion; `kid` header path/SQL injection;
`jku`/`x5u` SSRF to attacker JWKS; weak-secret brute (when offline). Each as a
"signal → test → impact" bullet with the exact crafted-token steps from the source.]
```

- [ ] **Step 4: Run the tests to verify they pass**

Run: `python3 -m pytest arsenal/tests/test_recon_skills_extraction.py -k "oauth_saml_sso_enriched or auth_bypass_enriched" -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add arsenal/skills/oauth-saml-sso/SKILL.md arsenal/skills/auth-bypass/SKILL.md arsenal/tests/test_recon_skills_extraction.py
git commit -m "feat(skills): A2 enrich oauth-saml-sso + auth-bypass with recon-skills field techniques"
```

---

## Task 5: ENRICH `attack-patterns-reference` + `wordpress-hunting` (A3 chains, append-only)

**Files:**
- Modify (append): `arsenal/skills/attack-patterns-reference/SKILL.md`, `arsenal/skills/wordpress-hunting/SKILL.md`
- Test: `arsenal/tests/test_recon_skills_extraction.py`
- Sources: `recon-skills/chains/cross-attack-chains` (→ attack-patterns-reference); `recon-skills/chains/wordpress-full-compromise` (→ wordpress-hunting)

**Interfaces:**
- Consumes: `_assert_enriched` (Task 4).
- Produces: `attack-patterns-reference` gains `## Cross-attack chains (bb context)`; `wordpress-hunting` gains `## Full-compromise chain (bb context)`; all prior content intact.

- [ ] **Step 1: Write the failing tests**

```python
def test_attack_patterns_reference_chains_appended():
    _assert_enriched("attack-patterns-reference", "## Cross-attack chains (bb context)", "P-01")


def test_wordpress_hunting_full_compromise_appended():
    _assert_enriched("wordpress-hunting", "## Full-compromise chain (bb context)", "## Chains")
```

- [ ] **Step 2: Run them to verify they fail**

Run: `python3 -m pytest arsenal/tests/test_recon_skills_extraction.py -k "attack_patterns_reference_chains or wordpress_hunting_full" -v`
Expected: FAIL — the appended sections are absent.

> If `P-01` is not the literal marker in the current `attack-patterns-reference` body, read the file and substitute an actual pre-existing token (e.g. `P-02`, or the `name: attack-patterns-reference` frontmatter line) as the `preserved_marker`. The point is to assert prior content survives.

- [ ] **Step 3: Append the chain sections (gap-checked)**

Read the current `attack-patterns-reference/SKILL.md` + `recon-skills/chains/cross-attack-chains`. Read the current `wordpress-hunting/SKILL.md` (note its existing `## Chains`) + `recon-skills/chains/wordpress-full-compromise`. GAP-CHECK: append only chains NOT already expressed.

Append to END of `arsenal/skills/attack-patterns-reference/SKILL.md`:

```markdown

## Cross-attack chains (bb context)

> Source: recon-skills/chains/cross-attack-chains (MIT)

[Only multi-step chains not already a P-/WP-/V- pattern above, e.g.: brute-force →
RCE; CORS exfiltration chains; CORS + open-registration + XMLRPC → full compromise.
Each chain as an ordered `step → step → impact` line so a hunter can match and
execute it.]
```

Append to END of `arsenal/skills/wordpress-hunting/SKILL.md`:

```markdown

## Full-compromise chain (bb context)

> Source: recon-skills/chains/wordpress-full-compromise (MIT)

[Only chain steps NOT already in the skill's existing `## Chains`, e.g.: CORS
user-enumeration → targeted phishing-page generation → authenticated `wp.uploadFile`
webshell → RCE verification. Ordered, copy-paste curl where the source provides it.]
```

- [ ] **Step 4: Run the tests to verify they pass**

Run: `python3 -m pytest arsenal/tests/test_recon_skills_extraction.py -k "attack_patterns_reference_chains or wordpress_hunting_full" -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add arsenal/skills/attack-patterns-reference/SKILL.md arsenal/skills/wordpress-hunting/SKILL.md arsenal/tests/test_recon_skills_extraction.py
git commit -m "feat(skills): A3 enrich attack-patterns-reference + wordpress-hunting with recon-skills chains"
```

---

## Task 6: Full arsenal suite + RAG ingestability

**Files:**
- (verification only; no new files)

**Interfaces:**
- Consumes: all new skills (Tasks 1-3) + enriches (Tasks 4-5).
- Produces: proof the new skills parse + ingest and the full arsenal suite is green.

- [ ] **Step 1: Confirm new skills parse + chunk (ingestability, no live model)**

Add to `arsenal/tests/test_recon_skills_extraction.py`:

```python
def test_new_lane2_skills_are_ingestable():
    for name in ("pentest-playbook", "recon-playbook", "cross-wave-delta-analysis"):
        fm, body = parse_md((ARSENAL_SKILLS / name / "SKILL.md").read_text(encoding="utf-8"))
        chunks = build_chunks(fm, body, name)
        assert chunks, f"{name}: produced no RAG chunks"
        assert fm["impact_tier"] == 3
```

> Use the SAME `parse_md`/`build_chunks` signatures the existing tests in this file use — if they differ (e.g. `parse_md` returns a single dict, or `build_chunks` takes other args), match the existing call sites verbatim rather than the sketch above.

- [ ] **Step 2: Run the ingestability test**

Run: `python3 -m pytest arsenal/tests/test_recon_skills_extraction.py -k ingestable -v`
Expected: PASS.

- [ ] **Step 3: Full arsenal suite + agent/rag/plugin**

Run: `python3 -m pytest arsenal/tests rag/tests agent/tests plugin/tests -q`
Expected: all green (content-only additions; no code path changed).

- [ ] **Step 4: Commit**

```bash
git add arsenal/tests/test_recon_skills_extraction.py
git commit -m "test(skills): lane-2 new skills are RAG-ingestable; full suite green"
```

---

## Self-Review notes (for the executor)

- **Spec coverage:** §3 A2 enrich → Task 4. §4 three new reference skills → Tasks 1-3. §5 two chain enriches → Task 5. §6 gap-check/attribution/no-code → the binding table + per-task source lines + zero code files touched. §7 testing → the harness assertions per task + Task 6 ingestability.
- **Additive proof:** every ENRICH test asserts the new section AND a pre-existing marker survive (`_assert_enriched`); new skills use `_assert_new_skill` (frontmatter + min length). No existing skill content is edited — only appended.
- **No code/routing change:** the only `.py` touched is the test file. No `personas`/`orchestrator`/`config`. A3 skills are tier-3 reference (rag_search), not routed.
- **Gap-check discipline:** Tasks 4 & 5 Step 3 require reading the target + sources and appending ONLY net-new technique/chains — the implementer must drop redundant lines, not paste sources wholesale.
- **Distillation:** `recon-playbook` (764-line source) and the chain sources must be distilled to lookup-grade reference, not dumped; min_chars floors guard against empty stubs, not a license to dump.
- **Marker robustness:** if a `preserved_marker` literal (`P-01`) isn't in the real target file, substitute an actual pre-existing token (notes in Task 5 Step 2).
