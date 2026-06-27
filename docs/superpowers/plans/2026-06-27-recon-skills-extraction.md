# recon-skills Extraction (spec item 2, lanes A1–A3) — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Extract the field-validated coverage amaterasu lacks from the sibling `recon-skills` repo (MIT) into amaterasu's skill + RAG layer — additively: NEW skills for uncovered classes, ENRICH appends for thinner existing skills, and methodology meta as reference skills.

**Architecture:** amaterasu's RAG auto-ingests `arsenal/skills/**/*.md` (source `arsenal`) and `plugin/assemble.py` symlinks every `arsenal/skills/<dir>` into the gitignored `skills/` plugin layout. So the entire extraction is **content under `arsenal/skills/`** — no Python/framework change. Each NEW skill is a new `arsenal/skills/<name>/SKILL.md` (amaterasu frontmatter schema); each ENRICH appends a marked section to an existing skill; methodology meta lands as reference skills. A final task re-ingests RAG and re-assembles the plugin.

**Tech Stack:** Markdown + YAML frontmatter (SKILL.md), Python 3 / pytest (deterministic frontmatter+chunk tests via `rag.ingest.parse_md`/`build_chunks` — no embedding model needed), amaterasu RAG (`rag/build ingest`), `plugin/assemble.py`.

## Global Constraints

- **Additive only.** Never overwrite an existing skill. NEW skills are new dirs. ENRICH tasks **append** a `## Field techniques (bb context)` section — `git diff` MUST show 0 deletions. (spec §2)
- **Source repo:** `/home/lucas/projects/bug-bounty/recon-skills` (MIT). Every extracted skill carries a `sources:` frontmatter list naming the recon-skills paths it distills (attribution). (spec §6)
- **amaterasu frontmatter schema** (so RAG ingest works): every NEW SKILL.md frontmatter MUST include `name:` (== dir name), `doc_id:` (== name), `capability_id:` (== name), `category:`, `vuln_class:`, `impact_tier:` (integer; ingest trusts it verbatim), `description:`, `sources:` (list), and a `tags: []` line (the ingest writeback rewrites it). (verified: `rag/ingest.py:meta_from_frontmatter`/`build_chunks`)
- **No mass-recon / sector-sweep workflow.** Item 2 takes vuln-class + framework + methodology knowledge only. Sector intel + script→tool wraps are item 3 (spec §3.A lane A4) — out of scope here. (spec §4)
- **Gap-check is binding:** only the skills in the table below are in scope. REDUNDANT candidates (amaterasu already covers) are explicitly excluded — do not port them.
- **Tests run from INSIDE the repo:** `python3 -m pytest arsenal/tests/...` (conftest roots imports). (CLAUDE.md)
- **Distillation, not copy:** port the NEW, bug-bounty-relevant techniques into amaterasu's skill structure (Crown Jewel Targets → Attack Surface → Procedure → Pitfalls → Verification). Drop SMB-sweep framing, sector tables, and anything amaterasu already says better.

## Gap-Check Table (the YAGNI gate — verified against amaterasu's 55 skills)

| recon-skills source(s) | amaterasu existing | Class | Action |
|---|---|---|---|
| `redteam/hunt-wordpress`, `recon/xmlrpc-exploitation`, `recon/cors-credential-wordpress`, `redteam/wp-plugin-cve-hunt` | none (zero WP coverage) | NEW | Task 1 → `hunt-wordpress` |
| `redteam/hunt-firebase`, `recon/firebase-supabase-attack` | `cloud-attack` (generic, no Firebase) | NEW | Task 2 → `hunt-firebase` |
| `redteam/hunt-supabase` | none | NEW | Task 3 → `hunt-supabase` |
| `redteam/hunt-grpc` | `graphql-security`, `websocket-hunting` (no gRPC) | NEW | Task 4 → `hunt-grpc` |
| `meta/attack-patterns-reference` | `methodology-mindset`, `web-vuln-reference` (no pattern catalog) | NEW (reference) | Task 5 → `attack-patterns-reference` |
| `meta/google-dorks-catalog` | `osint`, `recon-leak-hunting` (no dork catalog) | NEW (reference) | Task 6 → `google-dorks-catalog` |
| `redteam/hunt-nextjs`, `hunt-laravel`, `hunt-springboot`, `hunt-aspnet`, `hunt-nodejs` | `framework-specific-hunting` (thin/generic) | ENRICH | Task 7 |
| `redteam/vmware-vcenter-attack`, `recon/exchange-owa-attack`, `recon/zimbra-attack`, `redteam/okta-attack`, `redteam/m365-entra-attack` | `enterprise-appliance-attack` (generic) | ENRICH | Task 8 |
| `redteam/hunt-cicd`, `hunt-k8s`, `cloud-iam-deep` | `cloud-attack` | ENRICH | Task 9 |
| `redteam/hunt-dom`, `hunt-source-leak`, `hunt-xss/sqli/ssrf/idor/...` | `xss-hunting`, `recon-leak-hunting`, dedicated class skills | REDUNDANT | EXCLUDED |
| all `recon-*` sector skills, `wp-mass-recon`, `parallel-recon-triad` | n/a | OUT (item 3 / out of scope) | EXCLUDED |

---

## File Structure

| File | Responsibility | Action |
|---|---|---|
| `arsenal/skills/hunt-wordpress/SKILL.md` | WordPress hunt skill | Create |
| `arsenal/skills/hunt-firebase/SKILL.md` | Firebase/Firestore hunt skill | Create |
| `arsenal/skills/hunt-supabase/SKILL.md` | Supabase hunt skill | Create |
| `arsenal/skills/hunt-grpc/SKILL.md` | gRPC hunt skill | Create |
| `arsenal/skills/attack-patterns-reference/SKILL.md` | pattern catalog reference | Create |
| `arsenal/skills/google-dorks-catalog/SKILL.md` | dork catalog reference | Create |
| `arsenal/skills/framework-specific-hunting/SKILL.md` | framework skill | Modify (append) |
| `arsenal/skills/enterprise-appliance-attack/SKILL.md` | appliance skill | Modify (append) |
| `arsenal/skills/cloud-attack/SKILL.md` | cloud skill | Modify (append) |
| `arsenal/tests/test_recon_skills_extraction.py` | frontmatter + chunk + length tests for the new/enriched skills | Create (grown per task) |

---

## Shared test helper (created in Task 1, reused by Tasks 2–6)

All NEW-skill tasks assert the same properties deterministically — without the embedding model — using `rag.ingest.parse_md` + `build_chunks` (the tagger is pure regex; `build_chunks(..., "arsenal")` needs no embedder). Task 1 creates this helper at the top of `arsenal/tests/test_recon_skills_extraction.py`:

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
    # attribution: sources must reference the recon-skills repo
    assert any("recon-skills" in str(s) for s in fm["sources"]), \
        f"{name}: sources must attribute recon-skills"
    # RAG-ingestable + pre-tier honored
    chunks = build_chunks(fm, body, "arsenal")
    assert chunks, f"{name}: produced no chunks"
    assert chunks[0].impact_tier == expect_tier
    # substantive distillation, not a stub
    assert len(body) >= min_chars, f"{name}: body too short ({len(body)} < {min_chars})"
```

---

## Task 1: NEW skill `hunt-wordpress`

**Files:**
- Create: `arsenal/skills/hunt-wordpress/SKILL.md`
- Create: `arsenal/tests/test_recon_skills_extraction.py` (with the shared helper above + this task's test)

**Source material to distill** (read all four, port the NEW techniques, drop sector/SMB framing):
- `/home/lucas/projects/bug-bounty/recon-skills/redteam/hunt-wordpress/SKILL.md`
- `/home/lucas/projects/bug-bounty/recon-skills/recon/xmlrpc-exploitation/SKILL.md`
- `/home/lucas/projects/bug-bounty/recon-skills/recon/cors-credential-wordpress/SKILL.md`
- `/home/lucas/projects/bug-bounty/recon-skills/redteam/wp-plugin-cve-hunt/SKILL.md`

**Interfaces:**
- Produces: `arsenal/skills/hunt-wordpress/SKILL.md` (RAG-ingestable, `impact_tier: 1`) and the test file + `_assert_new_skill` helper that Tasks 2–6 reuse.

- [ ] **Step 1: Write the failing test**

Create `arsenal/tests/test_recon_skills_extraction.py` with the **shared helper** (copy it verbatim from the "Shared test helper" section above), then add:

```python
def test_hunt_wordpress_skill():
    _assert_new_skill("hunt-wordpress", expect_tier=1)
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest arsenal/tests/test_recon_skills_extraction.py::test_hunt_wordpress_skill -v`
Expected: FAIL — `hunt-wordpress/SKILL.md missing`.

- [ ] **Step 3: Write the skill**

Read the four source files above. Create `arsenal/skills/hunt-wordpress/SKILL.md` with this exact frontmatter:

```yaml
---
name: hunt-wordpress
description: "Hunt WordPress-specific vulnerabilities — REST API user enumeration, XMLRPC system.multicall brute force + pingback SSRF + wp.uploadFile webshell, CORS credential reflection on /wp-json, open registration → RCE chains, vulnerable plugin CVEs (ElementsKit, Revslider, WPDM, Gravity Forms), Application Passwords abuse, wp-config/debug-log exposure, author-archive ID enumeration. Use when a target runs WordPress — detected via /wp-content, /wp-json, /xmlrpc.php, X-Powered-By, or WooCommerce endpoints."
capability_id: hunt-wordpress
doc_id: hunt-wordpress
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

Then write the body distilling the NEW techniques, in amaterasu's skill structure:
`## Crown Jewel Targets` (the high-value WP findings, impact-ordered: CORS+creds, xmlrpc multicall+uploadFile, open-reg→RCE, plugin CVEs), `## Attack Surface Map` (the wp endpoint table), `## Procedure` (numbered, copy-paste curl/wpscan commands from the sources), `## Chains` (CORS+XMLRPC→RCE, open-reg→uploadFile→webshell), `## Pitfalls` (WC Store API nonce, intentionally-disabled APIs), `## Verification`. Keep it bug-bounty framed; drop the 28-sector tables.

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest arsenal/tests/test_recon_skills_extraction.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add arsenal/skills/hunt-wordpress/SKILL.md arsenal/tests/test_recon_skills_extraction.py
git commit -m "feat(skills): add hunt-wordpress (extracted from recon-skills)"
```

---

## Task 2: NEW skill `hunt-firebase`

**Files:**
- Create: `arsenal/skills/hunt-firebase/SKILL.md`
- Modify: `arsenal/tests/test_recon_skills_extraction.py` (add one test)

**Source material:**
- `/home/lucas/projects/bug-bounty/recon-skills/redteam/hunt-firebase/SKILL.md`
- `/home/lucas/projects/bug-bounty/recon-skills/recon/firebase-supabase-attack/SKILL.md`

**Interfaces:**
- Consumes: `_assert_new_skill` helper from Task 1.
- Produces: `arsenal/skills/hunt-firebase/SKILL.md` (`impact_tier: 1`).

- [ ] **Step 1: Write the failing test**

Append to `arsenal/tests/test_recon_skills_extraction.py`:

```python
def test_hunt_firebase_skill():
    _assert_new_skill("hunt-firebase", expect_tier=1)
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest arsenal/tests/test_recon_skills_extraction.py::test_hunt_firebase_skill -v`
Expected: FAIL — `hunt-firebase/SKILL.md missing`.

- [ ] **Step 3: Write the skill**

Read the two sources. Create `arsenal/skills/hunt-firebase/SKILL.md` with frontmatter:

```yaml
---
name: hunt-firebase
description: "Hunt Firebase / Firestore / GCP exposure — Firebase API key discovery in JS bundles (AIzaSy...), anonymous auth via signUp, Firestore collection enumeration + read/write with anon key, Realtime Database unauthenticated read/write, Storage bucket listing, leaked service-account JSON → IAM enumeration. Use when a JS bundle, APK, or .env reveals a Firebase API key or the target uses firebaseio.com / firestore.googleapis.com."
capability_id: hunt-firebase
doc_id: hunt-firebase
category: cloud
vuln_class: idor
impact_tier: 1
sources:
  - recon-skills/redteam/hunt-firebase
  - recon-skills/recon/firebase-supabase-attack
tags: []
---
```

Body (amaterasu structure): `## Crown Jewel Targets` (public Firestore read/write, RTDB no-auth, SA-key→IAM), `## Procedure` (key discovery → anon signUp → Firestore/RTDB probes — exact endpoints/commands from source), `## Pitfalls` (API key is meant to be public; the bug is the *rules*, not the key), `## Verification`.

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest arsenal/tests/test_recon_skills_extraction.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add arsenal/skills/hunt-firebase/SKILL.md arsenal/tests/test_recon_skills_extraction.py
git commit -m "feat(skills): add hunt-firebase (extracted from recon-skills)"
```

---

## Task 3: NEW skill `hunt-supabase`

**Files:**
- Create: `arsenal/skills/hunt-supabase/SKILL.md`
- Modify: `arsenal/tests/test_recon_skills_extraction.py` (add one test)

**Source material:**
- `/home/lucas/projects/bug-bounty/recon-skills/redteam/hunt-supabase/SKILL.md`

**Interfaces:**
- Consumes: `_assert_new_skill` from Task 1.
- Produces: `arsenal/skills/hunt-supabase/SKILL.md` (`impact_tier: 1`).

- [ ] **Step 1: Write the failing test**

Append:

```python
def test_hunt_supabase_skill():
    _assert_new_skill("hunt-supabase", expect_tier=1)
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest arsenal/tests/test_recon_skills_extraction.py::test_hunt_supabase_skill -v`
Expected: FAIL — `hunt-supabase/SKILL.md missing`.

- [ ] **Step 3: Write the skill**

Read the source. Create `arsenal/skills/hunt-supabase/SKILL.md` with frontmatter:

```yaml
---
name: hunt-supabase
description: "Hunt Supabase exposure — anon key discovery in JS bundles (eyJ...), REST table enumeration, Row Level Security (RLS) bypass via missing organization_id checks, RPC functions returning cross-tenant data, Storage bucket listing + unauthenticated upload/download, auth signUp/signIn with anon key, multi-tenant enumeration. Use when a JS bundle, .env, or APK reveals a Supabase URL (project.supabase.co) and anon key."
capability_id: hunt-supabase
doc_id: hunt-supabase
category: cloud
vuln_class: idor
impact_tier: 1
sources:
  - recon-skills/redteam/hunt-supabase
tags: []
---
```

Body: `## Crown Jewel Targets` (RLS bypass → cross-tenant data, unauth storage), `## Procedure` (anon-key → REST `/rest/v1/<table>` enum → RLS/RPC probes — exact endpoints from source), `## Pitfalls` (RLS misconfig is the bug; anon key is public by design), `## Verification`.

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest arsenal/tests/test_recon_skills_extraction.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add arsenal/skills/hunt-supabase/SKILL.md arsenal/tests/test_recon_skills_extraction.py
git commit -m "feat(skills): add hunt-supabase (extracted from recon-skills)"
```

---

## Task 4: NEW skill `hunt-grpc`

**Files:**
- Create: `arsenal/skills/hunt-grpc/SKILL.md`
- Modify: `arsenal/tests/test_recon_skills_extraction.py` (add one test)

**Source material:**
- `/home/lucas/projects/bug-bounty/recon-skills/redteam/hunt-grpc/SKILL.md`

**Interfaces:**
- Consumes: `_assert_new_skill` from Task 1.
- Produces: `arsenal/skills/hunt-grpc/SKILL.md` (`impact_tier: 2`).

- [ ] **Step 1: Write the failing test**

Append:

```python
def test_hunt_grpc_skill():
    _assert_new_skill("hunt-grpc", expect_tier=2)
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest arsenal/tests/test_recon_skills_extraction.py::test_hunt_grpc_skill -v`
Expected: FAIL — `hunt-grpc/SKILL.md missing`.

- [ ] **Step 3: Write the skill**

Read the source. Create `arsenal/skills/hunt-grpc/SKILL.md` with frontmatter:

```yaml
---
name: hunt-grpc
description: "Hunt gRPC vulnerabilities — server reflection enabled (enumerate all services/methods via grpcurl), missing auth / metadata-stripping on internal endpoints, plaintext gRPC over HTTP/2, proto file leakage, gRPC-Web / grpc-gateway transcoding injection, HTTP/2 Rapid Reset (CVE-2023-44487). Use when a target exposes HTTP/2 on 50051/443/8443/9090, grpcurl/grpcui detects reflection, or an Envoy/grpc-gateway proxy fronts a microservice."
capability_id: hunt-grpc
doc_id: hunt-grpc
category: web
vuln_class: auth-bypass
impact_tier: 2
sources:
  - recon-skills/redteam/hunt-grpc
tags: []
---
```

Body: `## Crown Jewel Targets` (reflection→method enum, missing-auth internal methods), `## Procedure` (grpcurl reflection list → describe → call without metadata — exact commands from source), `## Pitfalls` (reflection off ≠ secure; try known proto names), `## Verification`.

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest arsenal/tests/test_recon_skills_extraction.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add arsenal/skills/hunt-grpc/SKILL.md arsenal/tests/test_recon_skills_extraction.py
git commit -m "feat(skills): add hunt-grpc (extracted from recon-skills)"
```

---

## Task 5: NEW reference skill `attack-patterns-reference`

**Files:**
- Create: `arsenal/skills/attack-patterns-reference/SKILL.md`
- Modify: `arsenal/tests/test_recon_skills_extraction.py` (add one test)

**Source material:**
- `/home/lucas/projects/bug-bounty/recon-skills/meta/attack-patterns-reference/SKILL.md`

**Interfaces:**
- Consumes: `_assert_new_skill` from Task 1.
- Produces: `arsenal/skills/attack-patterns-reference/SKILL.md` (`impact_tier: 3` — reference/methodology, low rank so it never outranks an exploit card).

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

Body: distill the P-01..P-25, WP-01..WP-18, and CORS V1..V8 catalogs as compact tables (pattern id → signature → exploitation → impact). This is a reference, so the body IS the catalog. Drop sector-rate tables.

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest arsenal/tests/test_recon_skills_extraction.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add arsenal/skills/attack-patterns-reference/SKILL.md arsenal/tests/test_recon_skills_extraction.py
git commit -m "feat(skills): add attack-patterns-reference (extracted from recon-skills)"
```

---

## Task 6: NEW reference skill `google-dorks-catalog`

**Files:**
- Create: `arsenal/skills/google-dorks-catalog/SKILL.md`
- Modify: `arsenal/tests/test_recon_skills_extraction.py` (add one test)

**Source material:**
- `/home/lucas/projects/bug-bounty/recon-skills/meta/google-dorks-catalog/SKILL.md`

**Interfaces:**
- Consumes: `_assert_new_skill` from Task 1.
- Produces: `arsenal/skills/google-dorks-catalog/SKILL.md` (`impact_tier: 3`).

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

Body: the dork patterns grouped by category (exposed configs, secrets, backups, admin panels, GitHub code search), each with `site:{target}`-style usage. Reference body.

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest arsenal/tests/test_recon_skills_extraction.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add arsenal/skills/google-dorks-catalog/SKILL.md arsenal/tests/test_recon_skills_extraction.py
git commit -m "feat(skills): add google-dorks-catalog (extracted from recon-skills)"
```

---

## Task 7: ENRICH `framework-specific-hunting` (append-only)

**Files:**
- Modify: `arsenal/skills/framework-specific-hunting/SKILL.md` (append a section; 0 deletions)

**Source material to distill into the appended section:**
- `/home/lucas/projects/bug-bounty/recon-skills/redteam/hunt-nextjs/SKILL.md`
- `/home/lucas/projects/bug-bounty/recon-skills/redteam/hunt-laravel/SKILL.md`
- `/home/lucas/projects/bug-bounty/recon-skills/redteam/hunt-springboot/SKILL.md`
- `/home/lucas/projects/bug-bounty/recon-skills/redteam/hunt-aspnet/SKILL.md`
- `/home/lucas/projects/bug-bounty/recon-skills/redteam/hunt-nodejs/SKILL.md`

**Interfaces:**
- Produces: an appended `## Field techniques (bb context)` section with per-framework subsections. Existing content untouched.

- [ ] **Step 1: Read the existing skill + sources**

Read `arsenal/skills/framework-specific-hunting/SKILL.md` (to avoid duplicating what it already covers) and the five source files.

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

Replace each `[distilled …]` line with the actual ported techniques from the corresponding source file (commands + detection signatures). Add only what `framework-specific-hunting` does not already cover.

- [ ] **Step 3: Verify append-only**

Run: `git diff --stat arsenal/skills/framework-specific-hunting/SKILL.md`
Expected: insertions only, **0 deletions**. (If any deletion, you edited existing content — undo and re-append.)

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

## Task 8: ENRICH `enterprise-appliance-attack` (append-only)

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

## Task 9: ENRICH `cloud-attack` (append-only)

**Files:**
- Modify: `arsenal/skills/cloud-attack/SKILL.md` (append; 0 deletions)

**Source material:**
- `/home/lucas/projects/bug-bounty/recon-skills/redteam/hunt-cicd/SKILL.md`
- `/home/lucas/projects/bug-bounty/recon-skills/redteam/hunt-k8s/SKILL.md`
- `/home/lucas/projects/bug-bounty/recon-skills/redteam/cloud-iam-deep/SKILL.md`

**Interfaces:**
- Produces: appended `## Field techniques (bb context)` with CI/CD, Kubernetes, and cloud-IAM subsections. Existing content untouched.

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

## Task 10: Integration — assemble + RAG ingest + full suite

**Files:** none modified (verification + generated index only).

**Interfaces:**
- Consumes: the 6 new skills (Tasks 1–6) + 3 enriched skills (Tasks 7–9).
- Produces: confirmation that all 6 new skills are plugin-assembled (symlinked) and RAG-ingestable, and the whole suite is green.

- [ ] **Step 1: Run the extraction test suite**

Run: `python3 -m pytest arsenal/tests/test_recon_skills_extraction.py -v`
Expected: 6 PASS (hunt-wordpress, hunt-firebase, hunt-supabase, hunt-grpc, attack-patterns-reference, google-dorks-catalog).

- [ ] **Step 2: Re-assemble the plugin and confirm the new skills symlink**

Run: `python3 -m amaterasu.plugin.assemble`
Expected: prints `Assembled plugin: <N> skills ...` where N = previous count + 6.

Then confirm each new skill linked:
```bash
for s in hunt-wordpress hunt-firebase hunt-supabase hunt-grpc attack-patterns-reference google-dorks-catalog; do test -e "skills/$s/SKILL.md" && echo "OK $s" || echo "MISSING $s"; done
```
Expected: six `OK` lines.

- [ ] **Step 3: RAG ingest picks up the new skills (no model download needed — fake embedder)**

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
print('chunks ingested:', n)
assert n > 0
"
```
Expected: `chunks ingested: <N>` with N > 0 (confirms all `arsenal/skills/**/*.md`, including the 6 new + 3 enriched, parse and chunk without error — a malformed frontmatter would print a `skip` warning).

- [ ] **Step 4: Run the full arsenal suite**

Run: `python3 -m pytest arsenal/tests rag/tests -q`
Expected: all green.

- [ ] **Step 5: Rebuild the live RAG index (optional, needs the embedding model)**

Run: `python3 -m amaterasu.rag.build ingest`
Expected: completes; the new skills become retrievable via `rag_search`. If the embedding model is unavailable offline, skip this step and note it — the fake-embedder check in Step 3 already proves ingestability.

- [ ] **Step 6: Commit (if Step 5 produced index changes; otherwise nothing to commit)**

```bash
git add -A rag/chroma 2>/dev/null && git commit -m "chore(rag): reindex after recon-skills extraction" || echo "no index changes to commit"
```

---

## Self-Review (completed against the spec)

- **Spec coverage:** §3.A Lane A1 (gap-fill hunt skills) → Tasks 1–4 (hunt-wordpress/firebase/supabase/grpc). Lane A2 (ENRICH existing) → Tasks 7–9 (framework/appliance/cloud). Lane A3 (methodology meta) → Tasks 5–6 as reference skills (deviation from spec's "new RAG source `knowledge-base/recon-skills-meta/`": implemented as reference skills under `arsenal/skills/` instead, because RAG already auto-ingests that dir and amaterasu already keeps reference content as skills — methodology-mindset, web-vuln-reference — so no `ingest.py`/`config.py` change is needed; same retrieval outcome, less surface). §2 additive rule → NEW dirs + append-only ENRICH (0-deletion checks in Tasks 7–9). §6 attribution → `sources:` frontmatter + section source lines. Lane A4 (sector intel + scripts) is correctly deferred to item 3.
- **Placeholder scan:** the only bracketed `[distilled …]` markers are in the ENRICH tasks (7–9), where the *content* is necessarily distilled by the implementer from named source files — each is bounded by an exact source path, a required subsection structure, and an append-only + parses verification. NEW-skill bodies are likewise specified by exact source paths + required section list + a deterministic length/frontmatter/chunk test, which is the most concrete a content-distillation task can be without pre-writing the prose. No code step contains a placeholder.
- **Type consistency:** `_assert_new_skill(name, expect_tier, min_chars=1800)` is defined once in Task 1 and called with consistent signature in Tasks 2–6. Frontmatter keys in every NEW skill match `_REQUIRED_FM`. impact_tier values (1 for impact classes, 2 for grpc, 3 for reference) are consistent between each skill's frontmatter and its test.

## Out of scope (other plans)

Lane A4 sector-intel lookup + recon-skills script→tool wraps = **item 3** (separate plan). hexstrike cherry-pick = item 4. Arsenal corpus = item 5.
