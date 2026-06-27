# recon-skills Extraction (spec item 2, lanes A1–A3) — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Extract the field-validated coverage amaterasu lacks from the sibling `recon-skills` repo (MIT) into amaterasu's skill + RAG layer **and wire it into the orchestration** so the new skills are deterministically reachable by the hunt pipeline — additively.

**Architecture:** amaterasu's RAG auto-ingests `arsenal/skills/**/*.md` and `plugin/assemble.py` symlinks every `arsenal/skills/<dir>` into the gitignored `skills/` layout, so new content needs no framework change. BUT a skill is only *reached deterministically* by the hunt loop through two hops: `personas.TRIAGE_TECH_RULES` maps a fingerprint's tech tokens → suspected vuln classes, then `personas.skill_dir_for(class)` maps a class → a skill dir (via the `<class>-hunting` naming convention or `_SKILL_ALIASES`). Therefore the new dedicated skills are named `<class>-hunting` (so routing is automatic) AND a wiring task extends `TRIAGE_TECH_RULES` so WordPress/Firebase/Supabase/gRPC fingerprints emit those classes. ENRICH appends and reference skills ride RAG (`rag_search`) since they augment skills already in the flow. A final end-to-end task proves the whole umbrella still runs (`orchestrator --mock`) with the additions.

**Tech Stack:** Markdown + YAML frontmatter (SKILL.md), Python 3 / pytest (deterministic frontmatter+chunk+routing tests via `rag.ingest` + `agent.personas` — no embedding model needed), amaterasu RAG (`rag/build ingest`), `plugin/assemble.py`, `agent/orchestrator.py --mock`.

## Global Constraints

- **Additive only.** Never overwrite an existing skill or rule. NEW skills are new dirs; ENRICH tasks **append** a `## Field techniques (bb context)` section (`git diff` MUST show 0 deletions); the `TRIAGE_TECH_RULES` edit **adds** rules and only *extends* (never shrinks) the existing wordpress rule's class list. (spec §2)
- **Source repo:** `/home/lucas/projects/bug-bounty/recon-skills` (MIT). Every extracted skill carries a `sources:` frontmatter list naming the recon-skills paths it distills. (spec §6)
- **Skill naming = routing.** Dedicated hunt skills MUST be named `<class>-hunting` so `skill_dir_for("<class>")` resolves them with no alias. (verified: `agent/personas.py:skill_dir_for` tries `f"{vc}-hunting"` then `vc`)
- **amaterasu frontmatter schema** (so RAG ingest works): every NEW SKILL.md frontmatter MUST include `name:` (== dir name), `doc_id:` (== name), `capability_id:` (== name), `category:`, `vuln_class:`, `impact_tier:` (integer; ingest trusts it verbatim), `description:`, `sources:` (list), and a `tags: []` line. (verified: `rag/ingest.py`)
- **No mass-recon / sector-sweep workflow.** Vuln-class + framework + methodology knowledge only. Sector intel + script→tool wraps = item 3. (spec §4)
- **Gap-check is binding** — only the rows in the table below are in scope; REDUNDANT/OUT rows must not be ported.
- **Tests run from INSIDE the repo:** `python3 -m pytest agent/tests arsenal/tests` (conftest roots imports). (CLAUDE.md)
- **Distillation, not copy:** port NEW bug-bounty techniques into amaterasu's skill structure (Crown Jewel Targets → Attack Surface → Procedure → Pitfalls → Verification). Drop SMB-sweep framing and anything amaterasu already covers.

## Gap-Check Table (the YAGNI gate — verified against amaterasu's 55 skills + the routing chain)

| recon-skills source(s) | amaterasu existing | Class | Action |
|---|---|---|---|
| `redteam/hunt-wordpress`, `recon/xmlrpc-exploitation`, `recon/cors-credential-wordpress`, `redteam/wp-plugin-cve-hunt` | none (zero WP coverage) | NEW | Task 1 → `wordpress-hunting` |
| `redteam/hunt-firebase`, `recon/firebase-supabase-attack` | `cloud-attack` (generic) | NEW | Task 2 → `firebase-hunting` |
| `redteam/hunt-supabase` | none | NEW | Task 3 → `supabase-hunting` |
| `redteam/hunt-grpc` | `graphql-security`, `websocket-hunting` (no gRPC) | NEW | Task 4 → `grpc-hunting` |
| (routing glue) | `TRIAGE_TECH_RULES` lacks firebase/supabase/grpc; wordpress→no WP skill | WIRE | Task 5 → extend `TRIAGE_TECH_RULES` |
| `meta/attack-patterns-reference` | `methodology-mindset`, `web-vuln-reference` | NEW (reference) | Task 6 → `attack-patterns-reference` |
| `meta/google-dorks-catalog` | `osint`, `recon-leak-hunting` | NEW (reference) | Task 7 → `google-dorks-catalog` |
| `redteam/hunt-nextjs`, `hunt-laravel`, `hunt-springboot`, `hunt-aspnet`, `hunt-nodejs` | `framework-specific-hunting` (thin) | ENRICH | Task 8 |
| `redteam/vmware-vcenter-attack`, `recon/exchange-owa-attack`, `recon/zimbra-attack`, `redteam/okta-attack`, `redteam/m365-entra-attack` | `enterprise-appliance-attack` | ENRICH | Task 9 |
| `redteam/hunt-cicd`, `hunt-k8s`, `cloud-iam-deep` | `cloud-attack` | ENRICH | Task 10 |
| `redteam/hunt-dom`, `hunt-source-leak`, `hunt-xss/sqli/ssrf/idor/...` | dedicated class skills | REDUNDANT | EXCLUDED |
| all `recon-*` sector skills, `wp-mass-recon`, `parallel-recon-triad` | n/a | OUT (item 3) | EXCLUDED |

---

## File Structure

| File | Responsibility | Action |
|---|---|---|
| `arsenal/skills/wordpress-hunting/SKILL.md` | WordPress hunt skill | Create |
| `arsenal/skills/firebase-hunting/SKILL.md` | Firebase/Firestore hunt skill | Create |
| `arsenal/skills/supabase-hunting/SKILL.md` | Supabase hunt skill | Create |
| `arsenal/skills/grpc-hunting/SKILL.md` | gRPC hunt skill | Create |
| `agent/personas.py` | tech→class triage rules | Modify (append/extend `TRIAGE_TECH_RULES`) |
| `arsenal/skills/attack-patterns-reference/SKILL.md` | pattern catalog reference | Create |
| `arsenal/skills/google-dorks-catalog/SKILL.md` | dork catalog reference | Create |
| `arsenal/skills/framework-specific-hunting/SKILL.md` | framework skill | Modify (append) |
| `arsenal/skills/enterprise-appliance-attack/SKILL.md` | appliance skill | Modify (append) |
| `arsenal/skills/cloud-attack/SKILL.md` | cloud skill | Modify (append) |
| `arsenal/tests/test_recon_skills_extraction.py` | frontmatter+chunk+length tests for new skills | Create (grown per task) |
| `agent/tests/test_personas.py` | routing tests (skill_dir_for + tech_signals + build_context) | Modify (Tasks 5, 11) |

---

## Shared test helper (created in Task 1, reused by Tasks 2–4, 6–7)

NEW-skill tasks assert the same properties deterministically — without the embedding model — via `rag.ingest.parse_md` + `build_chunks` (the tagger is pure regex; `build_chunks(..., "arsenal")` needs no embedder). Task 1 creates this helper at the top of `arsenal/tests/test_recon_skills_extraction.py`:

```python
from amaterasu.rag.ingest import parse_md, build_chunks
from amaterasu.rag.config import ARSENAL_SKILLS

# amaterasu frontmatter keys RAG/ingest depend on (rag/ingest.py).
_REQUIRED_FM = ("name", "doc_id", "capability_id", "category", "vuln_class",
                "impact_tier", "description", "sources")


def _assert_new_skill(name: str, expect_tier: int, min_chars: int = 1800):
    """Validate a NEW arsenal skill: frontmatter schema, RAG-ingestability,
    pre-set impact tier, attribution, and a substantive (non-stub) body."""
    path = ARSENAL_SKILLS / name / "SKILL.md"
    assert path.exists(), f"{name}/SKILL.md missing"
    fm, body = parse_md(path.read_text(encoding="utf-8"))
    for key in _REQUIRED_FM:
        assert fm.get(key) not in (None, ""), f"{name}: missing frontmatter '{key}'"
    assert fm["name"] == name
    assert fm["doc_id"] == name
    assert fm["impact_tier"] == expect_tier
    assert any("recon-skills" in str(s) for s in fm["sources"]), \
        f"{name}: sources must attribute recon-skills"
    chunks = build_chunks(fm, body, "arsenal")
    assert chunks, f"{name}: produced no chunks"
    assert chunks[0].impact_tier == expect_tier
    assert len(body) >= min_chars, f"{name}: body too short ({len(body)} < {min_chars})"
```

---

## Task 1: NEW skill `wordpress-hunting`

**Files:**
- Create: `arsenal/skills/wordpress-hunting/SKILL.md`
- Create: `arsenal/tests/test_recon_skills_extraction.py` (shared helper + this test)

**Source material to distill** (read all four; port NEW techniques, drop sector/SMB framing):
- `/home/lucas/projects/bug-bounty/recon-skills/redteam/hunt-wordpress/SKILL.md`
- `/home/lucas/projects/bug-bounty/recon-skills/recon/xmlrpc-exploitation/SKILL.md`
- `/home/lucas/projects/bug-bounty/recon-skills/recon/cors-credential-wordpress/SKILL.md`
- `/home/lucas/projects/bug-bounty/recon-skills/redteam/wp-plugin-cve-hunt/SKILL.md`

**Interfaces:**
- Produces: `arsenal/skills/wordpress-hunting/SKILL.md` (`impact_tier: 1`); routes from class `wordpress` via `skill_dir_for` (Task 5 emits that class). Also creates the `_assert_new_skill` helper reused by Tasks 2–4, 6–7.

- [ ] **Step 1: Write the failing test**

Create `arsenal/tests/test_recon_skills_extraction.py` with the **shared helper** (verbatim from the section above), then add:

```python
def test_wordpress_hunting_skill():
    _assert_new_skill("wordpress-hunting", expect_tier=1)
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest arsenal/tests/test_recon_skills_extraction.py::test_wordpress_hunting_skill -v`
Expected: FAIL — `wordpress-hunting/SKILL.md missing`.

- [ ] **Step 3: Write the skill**

Read the four sources. Create `arsenal/skills/wordpress-hunting/SKILL.md` with this exact frontmatter:

```yaml
---
name: wordpress-hunting
description: "Hunt WordPress-specific vulnerabilities — REST API user enumeration, XMLRPC system.multicall brute force + pingback SSRF + wp.uploadFile webshell, CORS credential reflection on /wp-json, open registration → RCE chains, vulnerable plugin CVEs (ElementsKit, Revslider, WPDM, Gravity Forms), Application Passwords abuse, wp-config/debug-log exposure, author-archive ID enumeration. Use when a target runs WordPress — detected via /wp-content, /wp-json, /xmlrpc.php, X-Powered-By, or WooCommerce endpoints."
capability_id: wordpress-hunting
doc_id: wordpress-hunting
category: web
vuln_class: rce
impact_tier: 1
sources:
  - recon-skills/redteam/hunt-wordpress
  - recon-skills/recon/xmlrpc-exploitation
  - recon-skills/recon/cors-credential-wordpress
  - recon-skills/redteam/wp-plugin-cve-hunt
tags: []
---
```

Body in amaterasu structure: `## Crown Jewel Targets` (impact-ordered WP findings: CORS+creds, xmlrpc multicall+uploadFile, open-reg→RCE, plugin CVEs), `## Attack Surface Map` (wp endpoint table), `## Procedure` (numbered copy-paste curl/wpscan commands from sources), `## Chains` (CORS+XMLRPC→RCE; open-reg→uploadFile→webshell), `## Pitfalls` (WC Store API nonce, intentionally-disabled APIs), `## Verification`. Bug-bounty framed; no sector tables.

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest arsenal/tests/test_recon_skills_extraction.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add arsenal/skills/wordpress-hunting/SKILL.md arsenal/tests/test_recon_skills_extraction.py
git commit -m "feat(skills): add wordpress-hunting (extracted from recon-skills)"
```

---

## Task 2: NEW skill `firebase-hunting`

**Files:**
- Create: `arsenal/skills/firebase-hunting/SKILL.md`
- Modify: `arsenal/tests/test_recon_skills_extraction.py` (add one test)

**Source material:**
- `/home/lucas/projects/bug-bounty/recon-skills/redteam/hunt-firebase/SKILL.md`
- `/home/lucas/projects/bug-bounty/recon-skills/recon/firebase-supabase-attack/SKILL.md`

**Interfaces:**
- Consumes: `_assert_new_skill` (Task 1). Produces: `firebase-hunting/SKILL.md` (`impact_tier: 1`); routes from class `firebase` (Task 5).

- [ ] **Step 1: Write the failing test**

Append:

```python
def test_firebase_hunting_skill():
    _assert_new_skill("firebase-hunting", expect_tier=1)
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest arsenal/tests/test_recon_skills_extraction.py::test_firebase_hunting_skill -v`
Expected: FAIL — `firebase-hunting/SKILL.md missing`.

- [ ] **Step 3: Write the skill**

Read the two sources. Create `arsenal/skills/firebase-hunting/SKILL.md` with frontmatter:

```yaml
---
name: firebase-hunting
description: "Hunt Firebase / Firestore / GCP exposure — Firebase API key discovery in JS bundles (AIzaSy...), anonymous auth via signUp, Firestore collection enumeration + read/write with anon key, Realtime Database unauthenticated read/write, Storage bucket listing, leaked service-account JSON → IAM enumeration. Use when a JS bundle, APK, or .env reveals a Firebase API key or the target uses firebaseio.com / firestore.googleapis.com."
capability_id: firebase-hunting
doc_id: firebase-hunting
category: cloud
vuln_class: idor
impact_tier: 1
sources:
  - recon-skills/redteam/hunt-firebase
  - recon-skills/recon/firebase-supabase-attack
tags: []
---
```

Body: `## Crown Jewel Targets` (public Firestore read/write, RTDB no-auth, SA-key→IAM), `## Procedure` (key discovery → anon signUp → Firestore/RTDB probes, exact endpoints from source), `## Pitfalls` (API key is public by design — the bug is the *rules*), `## Verification`.

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest arsenal/tests/test_recon_skills_extraction.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add arsenal/skills/firebase-hunting/SKILL.md arsenal/tests/test_recon_skills_extraction.py
git commit -m "feat(skills): add firebase-hunting (extracted from recon-skills)"
```

---

## Task 3: NEW skill `supabase-hunting`

**Files:**
- Create: `arsenal/skills/supabase-hunting/SKILL.md`
- Modify: `arsenal/tests/test_recon_skills_extraction.py` (add one test)

**Source material:**
- `/home/lucas/projects/bug-bounty/recon-skills/redteam/hunt-supabase/SKILL.md`

**Interfaces:**
- Consumes: `_assert_new_skill` (Task 1). Produces: `supabase-hunting/SKILL.md` (`impact_tier: 1`); routes from class `supabase` (Task 5).

- [ ] **Step 1: Write the failing test**

Append:

```python
def test_supabase_hunting_skill():
    _assert_new_skill("supabase-hunting", expect_tier=1)
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest arsenal/tests/test_recon_skills_extraction.py::test_supabase_hunting_skill -v`
Expected: FAIL — `supabase-hunting/SKILL.md missing`.

- [ ] **Step 3: Write the skill**

Read the source. Create `arsenal/skills/supabase-hunting/SKILL.md` with frontmatter:

```yaml
---
name: supabase-hunting
description: "Hunt Supabase exposure — anon key discovery in JS bundles (eyJ...), REST table enumeration, Row Level Security (RLS) bypass via missing organization_id checks, RPC functions returning cross-tenant data, Storage bucket listing + unauthenticated upload/download, auth signUp/signIn with anon key, multi-tenant enumeration. Use when a JS bundle, .env, or APK reveals a Supabase URL (project.supabase.co) and anon key."
capability_id: supabase-hunting
doc_id: supabase-hunting
category: cloud
vuln_class: idor
impact_tier: 1
sources:
  - recon-skills/redteam/hunt-supabase
tags: []
---
```

Body: `## Crown Jewel Targets` (RLS bypass → cross-tenant data, unauth storage), `## Procedure` (anon-key → `/rest/v1/<table>` enum → RLS/RPC probes, exact endpoints from source), `## Pitfalls` (RLS misconfig is the bug; anon key is public by design), `## Verification`.

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest arsenal/tests/test_recon_skills_extraction.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add arsenal/skills/supabase-hunting/SKILL.md arsenal/tests/test_recon_skills_extraction.py
git commit -m "feat(skills): add supabase-hunting (extracted from recon-skills)"
```

---

## Task 4: NEW skill `grpc-hunting`

**Files:**
- Create: `arsenal/skills/grpc-hunting/SKILL.md`
- Modify: `arsenal/tests/test_recon_skills_extraction.py` (add one test)

**Source material:**
- `/home/lucas/projects/bug-bounty/recon-skills/redteam/hunt-grpc/SKILL.md`

**Interfaces:**
- Consumes: `_assert_new_skill` (Task 1). Produces: `grpc-hunting/SKILL.md` (`impact_tier: 2`); routes from class `grpc` (Task 5).

- [ ] **Step 1: Write the failing test**

Append:

```python
def test_grpc_hunting_skill():
    _assert_new_skill("grpc-hunting", expect_tier=2)
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest arsenal/tests/test_recon_skills_extraction.py::test_grpc_hunting_skill -v`
Expected: FAIL — `grpc-hunting/SKILL.md missing`.

- [ ] **Step 3: Write the skill**

Read the source. Create `arsenal/skills/grpc-hunting/SKILL.md` with frontmatter:

```yaml
---
name: grpc-hunting
description: "Hunt gRPC vulnerabilities — server reflection enabled (enumerate all services/methods via grpcurl), missing auth / metadata-stripping on internal endpoints, plaintext gRPC over HTTP/2, proto file leakage, gRPC-Web / grpc-gateway transcoding injection, HTTP/2 Rapid Reset (CVE-2023-44487). Use when a target exposes HTTP/2 on 50051/443/8443/9090, grpcurl/grpcui detects reflection, or an Envoy/grpc-gateway proxy fronts a microservice."
capability_id: grpc-hunting
doc_id: grpc-hunting
category: web
vuln_class: auth-bypass
impact_tier: 2
sources:
  - recon-skills/redteam/hunt-grpc
tags: []
---
```

Body: `## Crown Jewel Targets` (reflection→method enum, missing-auth internal methods), `## Procedure` (grpcurl reflection list → describe → call without metadata, exact commands from source), `## Pitfalls` (reflection off ≠ secure; try known proto names), `## Verification`.

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest arsenal/tests/test_recon_skills_extraction.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add arsenal/skills/grpc-hunting/SKILL.md arsenal/tests/test_recon_skills_extraction.py
git commit -m "feat(skills): add grpc-hunting (extracted from recon-skills)"
```

---

## Task 5: Wire the new classes into triage routing

**Files:**
- Modify: `agent/personas.py` (the `TRIAGE_TECH_RULES` list)
- Modify: `agent/tests/test_personas.py` (add routing tests; update the existing wordpress-rule assertion if present)

**Interfaces:**
- Consumes: the four `*-hunting` skill dirs (Tasks 1–4) — `skill_dir_for` checks dir existence, so they must exist first.
- Produces: fingerprints containing wordpress/firebase/firestore/supabase/grpc tokens now emit the `wordpress`/`firebase`/`supabase`/`grpc` suspected classes, which `skill_dir_for` routes to the new skills. Consumed by the hunt dispatch and by Task 11's E2E checks.

- [ ] **Step 1: Write the failing tests**

Add to `agent/tests/test_personas.py`:

```python
def test_new_recon_skill_classes_route_to_skills():
    from amaterasu.agent.personas import skill_dir_for
    assert skill_dir_for("wordpress") == "wordpress-hunting"
    assert skill_dir_for("firebase") == "firebase-hunting"
    assert skill_dir_for("supabase") == "supabase-hunting"
    assert skill_dir_for("grpc") == "grpc-hunting"


def test_tech_signals_emit_new_recon_classes():
    from amaterasu.agent.personas import tech_signals
    fp = {
        "server": {"tech": ["WordPress", "grpc"]},
        "client": {},
        "js": {"endpoints": [
            "https://proj.firebaseio.com/users.json",
            "https://abc.supabase.co/rest/v1/profiles",
        ]},
    }
    classes = {s["vuln_class"] for s in tech_signals(fp)}
    assert {"wordpress", "firebase", "supabase", "grpc"} <= classes
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python3 -m pytest agent/tests/test_personas.py::test_new_recon_skill_classes_route_to_skills agent/tests/test_personas.py::test_tech_signals_emit_new_recon_classes -v`
Expected: FAIL — `skill_dir_for("wordpress")` returns None (no rule yet); `tech_signals` lacks the new classes.

- [ ] **Step 3: Extend `TRIAGE_TECH_RULES`**

In `agent/personas.py`, change the existing wordpress rule from:

```python
    ("wordpress", ["sqli", "xss", "rce"], 0.5),
```

to (ADD `"wordpress"` first — keeps the existing classes):

```python
    ("wordpress", ["wordpress", "sqli", "xss", "rce"], 0.5),
```

Then add these rules to the `TRIAGE_TECH_RULES` list (e.g. directly after the wordpress line):

```python
    ("firebase", ["firebase", "idor"], 0.6),
    ("firebaseio", ["firebase", "idor"], 0.7),
    ("firestore", ["firebase", "idor"], 0.7),
    ("supabase", ["supabase", "idor"], 0.7),
    ("grpc", ["grpc", "auth-bypass"], 0.5),
    ("grpc-web", ["grpc", "auth-bypass"], 0.6),
```

- [ ] **Step 4: Run the personas suite**

Run: `python3 -m pytest agent/tests/test_personas.py -v`
Expected: the two new tests PASS. If the pre-existing `test_tech_signals_maps_fingerprint_to_classes` asserted wordpress→exactly `{sqli,xss,rce}` and now fails, update that assertion to include `wordpress` (legitimate — same rule, intentionally extended). Do not weaken any other assertion.

- [ ] **Step 5: Commit**

```bash
git add agent/personas.py agent/tests/test_personas.py
git commit -m "feat(agent): route wordpress/firebase/supabase/grpc fingerprints to new skills"
```

---

## Task 6: NEW reference skill `attack-patterns-reference`

**Files:**
- Create: `arsenal/skills/attack-patterns-reference/SKILL.md`
- Modify: `arsenal/tests/test_recon_skills_extraction.py` (add one test)

**Source material:**
- `/home/lucas/projects/bug-bounty/recon-skills/meta/attack-patterns-reference/SKILL.md`

**Interfaces:**
- Consumes: `_assert_new_skill` (Task 1). Produces: `attack-patterns-reference/SKILL.md` (`impact_tier: 3` — reference; pulled via `rag_search`, not deterministically routed).

- [ ] **Step 1: Write the failing test**

Append:

```python
def test_attack_patterns_reference_skill():
    _assert_new_skill("attack-patterns-reference", expect_tier=3)
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest arsenal/tests/test_recon_skills_extraction.py::test_attack_patterns_reference_skill -v`
Expected: FAIL — `attack-patterns-reference/SKILL.md missing`.

- [ ] **Step 3: Write the skill**

Read the source. Create `arsenal/skills/attack-patterns-reference/SKILL.md` with frontmatter:

```yaml
---
name: attack-patterns-reference
description: "Field-validated catalog of recurring attack patterns to match against a finding — 25 attack patterns (P-01..P-25), 18 WordPress abuse patterns (WP-01..WP-18), and 8 CORS misconfiguration variants (V1..V8). Use during triage/hunt to recognize a known pattern and jump to its exploitation path."
capability_id: attack-patterns-reference
doc_id: attack-patterns-reference
category: methodology
vuln_class: recon
impact_tier: 3
sources:
  - recon-skills/meta/attack-patterns-reference
tags: []
---
```

Body: the P-01..P-25, WP-01..WP-18, and CORS V1..V8 catalogs as compact tables (pattern id → signature → exploitation → impact). The body IS the catalog. Drop sector-rate tables.

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest arsenal/tests/test_recon_skills_extraction.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add arsenal/skills/attack-patterns-reference/SKILL.md arsenal/tests/test_recon_skills_extraction.py
git commit -m "feat(skills): add attack-patterns-reference (extracted from recon-skills)"
```

---

## Task 7: NEW reference skill `google-dorks-catalog`

**Files:**
- Create: `arsenal/skills/google-dorks-catalog/SKILL.md`
- Modify: `arsenal/tests/test_recon_skills_extraction.py` (add one test)

**Source material:**
- `/home/lucas/projects/bug-bounty/recon-skills/meta/google-dorks-catalog/SKILL.md`

**Interfaces:**
- Consumes: `_assert_new_skill` (Task 1). Produces: `google-dorks-catalog/SKILL.md` (`impact_tier: 3`).

- [ ] **Step 1: Write the failing test**

Append:

```python
def test_google_dorks_catalog_skill():
    _assert_new_skill("google-dorks-catalog", expect_tier=3, min_chars=1200)
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest arsenal/tests/test_recon_skills_extraction.py::test_google_dorks_catalog_skill -v`
Expected: FAIL — `google-dorks-catalog/SKILL.md missing`.

- [ ] **Step 3: Write the skill**

Read the source. Create `arsenal/skills/google-dorks-catalog/SKILL.md` with frontmatter:

```yaml
---
name: google-dorks-catalog
description: "High-precision Google/GitHub dork catalog for exposed configs, secrets, credentials, backups, and admin panels — real-world validated, grouped by service type. Use during recon/OSINT to find exposed assets for a target domain without sending traffic to the target."
capability_id: google-dorks-catalog
doc_id: google-dorks-catalog
category: recon
vuln_class: recon
impact_tier: 3
sources:
  - recon-skills/meta/google-dorks-catalog
tags: []
---
```

Body: dork patterns grouped by category (exposed configs, secrets, backups, admin panels, GitHub code search), each with `site:{target}`-style usage. Reference body.

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest arsenal/tests/test_recon_skills_extraction.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add arsenal/skills/google-dorks-catalog/SKILL.md arsenal/tests/test_recon_skills_extraction.py
git commit -m "feat(skills): add google-dorks-catalog (extracted from recon-skills)"
```

---

## Task 8: ENRICH `framework-specific-hunting` (append-only)

**Files:**
- Modify: `arsenal/skills/framework-specific-hunting/SKILL.md` (append; 0 deletions)

**Source material:**
- `/home/lucas/projects/bug-bounty/recon-skills/redteam/hunt-nextjs/SKILL.md`
- `/home/lucas/projects/bug-bounty/recon-skills/redteam/hunt-laravel/SKILL.md`
- `/home/lucas/projects/bug-bounty/recon-skills/redteam/hunt-springboot/SKILL.md`
- `/home/lucas/projects/bug-bounty/recon-skills/redteam/hunt-aspnet/SKILL.md`
- `/home/lucas/projects/bug-bounty/recon-skills/redteam/hunt-nodejs/SKILL.md`

**Interfaces:**
- Produces: an appended `## Field techniques (bb context)` section with per-framework subsections. Existing content untouched. (Reachable via `rag_search`; the existing `next.js`/`react` triage rules already bring framework hunters into the flow.)

- [ ] **Step 1: Read the existing skill + sources**

Read `arsenal/skills/framework-specific-hunting/SKILL.md` (to avoid duplicating coverage) and the five source files.

- [ ] **Step 2: Append the section**

Append to the END of `arsenal/skills/framework-specific-hunting/SKILL.md`:

```markdown
## Field techniques (bb context)

> Sources: recon-skills (MIT) — hunt-nextjs, hunt-laravel, hunt-springboot, hunt-aspnet, hunt-nodejs.

### Next.js
[distilled NEW techniques: Server Actions arbitrary function exec, middleware auth bypass via static-asset paths, /_next/image SSRF, ISR cache poisoning, RSC payload leakage, source-map exposure]

### Laravel
[distilled NEW techniques from hunt-laravel]

### Spring Boot
[distilled NEW techniques from hunt-springboot: actuator endpoints, heapdump, env]

### ASP.NET
[distilled NEW techniques from hunt-aspnet]

### Node.js
[distilled NEW techniques from hunt-nodejs]
```

Replace each `[distilled …]` line with the actual ported techniques (commands + detection signatures) from the corresponding source. Add only what the existing skill lacks.

- [ ] **Step 3: Verify append-only**

Run: `git diff --stat arsenal/skills/framework-specific-hunting/SKILL.md`
Expected: insertions only, **0 deletions**.

- [ ] **Step 4: Verify the skill still parses**

Run:
```bash
python3 -c "from amaterasu.rag.ingest import parse_md; from amaterasu.rag.config import ARSENAL_SKILLS; fm,b=parse_md((ARSENAL_SKILLS/'framework-specific-hunting'/'SKILL.md').read_text()); print('OK', fm['name'], len(b))"
```
Expected: `OK framework-specific-hunting <len>`.

- [ ] **Step 5: Commit**

```bash
git add arsenal/skills/framework-specific-hunting/SKILL.md
git commit -m "docs(skills): enrich framework-specific-hunting with recon-skills field techniques"
```

---

## Task 9: ENRICH `enterprise-appliance-attack` (append-only)

**Files:**
- Modify: `arsenal/skills/enterprise-appliance-attack/SKILL.md` (append; 0 deletions)

**Source material:**
- `/home/lucas/projects/bug-bounty/recon-skills/redteam/vmware-vcenter-attack/SKILL.md`
- `/home/lucas/projects/bug-bounty/recon-skills/recon/exchange-owa-attack/SKILL.md`
- `/home/lucas/projects/bug-bounty/recon-skills/recon/zimbra-attack/SKILL.md`
- `/home/lucas/projects/bug-bounty/recon-skills/redteam/okta-attack/SKILL.md`
- `/home/lucas/projects/bug-bounty/recon-skills/redteam/m365-entra-attack/SKILL.md`

**Interfaces:**
- Produces: appended `## Field techniques (bb context)` with per-appliance subsections. Existing content untouched.

- [ ] **Step 1: Read the existing skill + sources**

Read `arsenal/skills/enterprise-appliance-attack/SKILL.md` and the five source files.

- [ ] **Step 2: Append the section**

Append to the END of `arsenal/skills/enterprise-appliance-attack/SKILL.md`:

```markdown
## Field techniques (bb context)

> Sources: recon-skills (MIT) — vmware-vcenter-attack, exchange-owa-attack, zimbra-attack, okta-attack, m365-entra-attack.

### VMware vCenter
[distilled NEW techniques + known CVE probes]

### Exchange / OWA
[distilled NEW techniques: NTLM AD info leak via OWA, password spray on mail subdomain]

### Zimbra
[distilled NEW techniques + known CVE probes]

### Okta
[distilled NEW techniques: tenant/SSO enumeration, misconfig probes]

### Microsoft 365 / Entra
[distilled NEW techniques: tenant enumeration, conditional-access/SSO probes]
```

Replace each `[distilled …]` with the actual ported techniques (detection + scope-safe probes) from each source. Add only what the existing skill lacks.

- [ ] **Step 3: Verify append-only**

Run: `git diff --stat arsenal/skills/enterprise-appliance-attack/SKILL.md`
Expected: insertions only, **0 deletions**.

- [ ] **Step 4: Verify the skill still parses**

Run:
```bash
python3 -c "from amaterasu.rag.ingest import parse_md; from amaterasu.rag.config import ARSENAL_SKILLS; fm,b=parse_md((ARSENAL_SKILLS/'enterprise-appliance-attack'/'SKILL.md').read_text()); print('OK', fm['name'], len(b))"
```
Expected: `OK enterprise-appliance-attack <len>`.

- [ ] **Step 5: Commit**

```bash
git add arsenal/skills/enterprise-appliance-attack/SKILL.md
git commit -m "docs(skills): enrich enterprise-appliance-attack with recon-skills field techniques"
```

---

## Task 10: ENRICH `cloud-attack` (append-only)

**Files:**
- Modify: `arsenal/skills/cloud-attack/SKILL.md` (append; 0 deletions)

**Source material:**
- `/home/lucas/projects/bug-bounty/recon-skills/redteam/hunt-cicd/SKILL.md`
- `/home/lucas/projects/bug-bounty/recon-skills/redteam/hunt-k8s/SKILL.md`
- `/home/lucas/projects/bug-bounty/recon-skills/redteam/cloud-iam-deep/SKILL.md`

**Interfaces:**
- Produces: appended `## Field techniques (bb context)` with CI/CD, Kubernetes, cloud-IAM subsections. Existing content untouched.

- [ ] **Step 1: Read the existing skill + sources**

Read `arsenal/skills/cloud-attack/SKILL.md` and the three source files.

- [ ] **Step 2: Append the section**

Append to the END of `arsenal/skills/cloud-attack/SKILL.md`:

```markdown
## Field techniques (bb context)

> Sources: recon-skills (MIT) — hunt-cicd, hunt-k8s, cloud-iam-deep.

### CI/CD
[distilled NEW techniques: exposed CI configs, secrets in pipeline files, runner abuse]

### Kubernetes
[distilled NEW techniques: exposed kubelet/API, dashboard, etcd, metadata]

### Cloud IAM (AWS/GCP/Azure)
[distilled NEW techniques: SA-key abuse, IAM enumeration, role guessing from IMDS]
```

Replace each `[distilled …]` with the actual ported techniques from each source. Add only what `cloud-attack` does not already cover.

- [ ] **Step 3: Verify append-only**

Run: `git diff --stat arsenal/skills/cloud-attack/SKILL.md`
Expected: insertions only, **0 deletions**.

- [ ] **Step 4: Verify the skill still parses**

Run:
```bash
python3 -c "from amaterasu.rag.ingest import parse_md; from amaterasu.rag.config import ARSENAL_SKILLS; fm,b=parse_md((ARSENAL_SKILLS/'cloud-attack'/'SKILL.md').read_text()); print('OK', fm['name'], len(b))"
```
Expected: `OK cloud-attack <len>`.

- [ ] **Step 5: Commit**

```bash
git add arsenal/skills/cloud-attack/SKILL.md
git commit -m "docs(skills): enrich cloud-attack with recon-skills field techniques"
```

---

## Task 11: End-to-end — umbrella works with the new skills + leaklens

**Files:**
- Modify: `agent/tests/test_personas.py` (add the E2E persona-injection routing test)

**Interfaces:**
- Consumes: all new skills (Tasks 1–7) + the routing wiring (Task 5) + the ENRICH appends (Tasks 8–10) + leaklens (item 1, already merged).
- Produces: proof the full orchestration reaches the new content and the pipeline still runs end-to-end with fakes.

- [ ] **Step 1: E2E routing test — fingerprint → class → injected skill**

Add to `agent/tests/test_personas.py`:

```python
def test_wordpress_fingerprint_injects_wordpress_skill_end_to_end():
    """Fingerprint -> tech_signals -> hunt persona inlines the WP skill body."""
    from amaterasu.agent.personas import tech_signals, build_context
    fp = {"server": {"tech": ["WordPress"]}, "client": {}, "js": {"endpoints": []}}
    sigs = tech_signals(fp)
    top = sigs[0]["vuln_class"]                 # highest-confidence class
    # the WP class must be present and route to the WP skill
    classes = [s["vuln_class"] for s in sigs]
    assert "wordpress" in classes
    ctx = build_context("hunt", "wordpress")
    assert "# SKILL: wordpress-hunting" in ctx
    assert len(ctx) > 500                       # real skill text inlined, not empty
```

Run: `python3 -m pytest agent/tests/test_personas.py::test_wordpress_fingerprint_injects_wordpress_skill_end_to_end -v`
Expected: PASS (depends on Tasks 1 + 5).

- [ ] **Step 2: Confirm leaklens (item 1) still reachable in the registry**

Run:
```bash
python3 -c "
from amaterasu.arsenal.registry import load_registry, index_by_name
t = index_by_name(load_registry())['leaklens']
print('leaklens engine=%s safety=%s output=%s' % (t['engine'], t['safety'], t['output']))
"
```
Expected: `leaklens engine=kali safety=passive output=json`.

- [ ] **Step 3: Re-assemble the plugin; confirm the 6 new skills symlink**

Run: `python3 -m amaterasu.plugin.assemble`
Then:
```bash
for s in wordpress-hunting firebase-hunting supabase-hunting grpc-hunting attack-patterns-reference google-dorks-catalog; do test -e "skills/$s/SKILL.md" && echo "OK $s" || echo "MISSING $s"; done
```
Expected: six `OK` lines.

- [ ] **Step 4: RAG ingest picks up everything (fake embedder, no model download)**

Run:
```bash
python3 -c "
from amaterasu.rag.ingest import ingest_corpus
class E:
    def encode(self, texts): return [[0.0] for _ in texts]
class S:
    n=0
    def upsert(self, chunks, vecs): S.n+=len(chunks)
n = ingest_corpus(E(), S(), writeback=False)
print('chunks ingested:', n); assert n > 0
"
```
Expected: `chunks ingested: <N>` (N > 0; any malformed skill would print a `skip` warning to stderr).

- [ ] **Step 5: Whole-pipeline smoke with fakes (`--mock`)**

Run:
```bash
TMP=$(mktemp -d); printf 'example.com\n' > "$TMP/program.txt"
python3 -m amaterasu.agent.orchestrator example.com --scope "$TMP" --mock; echo "exit=$?"
```
Expected: pipeline runs through its phases and `exit=0` (proves the new skills + triage rules + ENRICH appends don't break orchestration). If `--mock` requires extra flags in this build, consult `agent/orchestrator.py` `main()` and adjust — the deliverable is a clean full-pipeline run.

- [ ] **Step 6: Full suite**

Run: `python3 -m pytest agent/tests arsenal/tests rag/tests plugin/tests -q`
Expected: all green.

- [ ] **Step 7: Rebuild the live RAG index (optional; needs the embedding model)**

Run: `python3 -m amaterasu.rag.build ingest`
Expected: completes; the new skills become retrievable via `rag_search`. Skip + note if the model is unavailable offline (Step 4 already proved ingestability).

- [ ] **Step 8: Commit**

```bash
git add agent/tests/test_personas.py
git commit -m "test(agent): E2E — wordpress fingerprint routes to wordpress-hunting skill"
```

---

## Self-Review (completed against the spec + the user's umbrella-integration requirement)

- **Spec coverage:** §3.A Lane A1 → Tasks 1–4 (wordpress/firebase/supabase/grpc, named `<class>-hunting` so routing is automatic). Lane A2 → Tasks 8–10 (framework/appliance/cloud ENRICH). Lane A3 → Tasks 6–7 as reference skills (deviation from spec's "new RAG source `knowledge-base/recon-skills-meta/`": implemented as reference skills under `arsenal/skills/`, because RAG already auto-ingests that dir and amaterasu already keeps reference content as skills — no `ingest.py`/`config.py` change; same retrieval outcome). §2 additive → NEW dirs + append-only ENRICH (0-deletion checks) + `TRIAGE_TECH_RULES` extended not shrunk. §6 attribution → `sources:` frontmatter + section source lines.
- **User requirement (umbrella works with new tooling + enrichment):** Task 5 wires fingerprint→class so the new skills are *deterministically reached*, not just present on disk; Task 11 proves the chain end-to-end (fingerprint → tech_signals → build_context inlines the skill), confirms leaklens (item 1) is still registry-reachable, re-assembles the plugin, re-ingests RAG, and runs the full `--mock` pipeline. This directly answers "make sure the complete flow / orchestration / umbrella works."
- **Placeholder scan:** the only bracketed `[distilled …]` markers are in ENRICH Tasks 8–10, where the content is necessarily distilled by the implementer from named source files, bounded by exact source paths + required subsection structure + append-only/parses verification. NEW-skill bodies are specified by exact source paths + required sections + a deterministic frontmatter/chunk/length test. No code step contains a placeholder.
- **Type consistency:** `_assert_new_skill(name, expect_tier, min_chars=1800)` defined once (Task 1), called with consistent signature (Tasks 2–4, 6–7). Frontmatter keys match `_REQUIRED_FM` in every NEW skill. Skill dir names (`<class>-hunting`) match the classes emitted by the Task 5 `TRIAGE_TECH_RULES` rules and asserted by `skill_dir_for` in Tasks 5 + 11. impact_tier values (1 impact / 2 grpc / 3 reference) are consistent between each skill's frontmatter and its test.

## Out of scope (other plans)

Lane A4 sector-intel lookup + recon-skills script→tool wraps = **item 3**. hexstrike cherry-pick = item 4. Arsenal corpus = item 5. Auto-invoking leaklens inside the recon phase (vs. agent-invoked via the runner) is a deliberate non-goal here — leaklens stays agent-invoked through the documented `recon-leak-hunting` skill.
