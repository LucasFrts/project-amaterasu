# Playbook & Flow Enrichment Implementation Plan (Spec A)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Fold 6 recon-skills methodology/infra skills into amaterasu's reference corpus, align the hunt flow with their methodology, and promote `jwt` + dedicated `laravel`/`nodejs`/`nextjs`/`springboot` vuln classes into deterministic routing.

**Architecture:** amaterasu routes a vuln_class to a skill via `vuln_catalog.CATALOG` (data) + emit rules (`endpoint_matrix._raw_classes` for endpoint-conditional, `personas.TRIAGE_TECH_RULES` for tech-conditional) + `personas.skill_dir_for` (dir resolution) + `fingerprint` tokens (what the tech rules match). Reference-only skills (`personas._REFERENCE_ONLY`) are not auto-injected — the hunter pulls them via `rag_search`. Source skills live in `arsenal/skills/<name>/SKILL.md`; `plugin/assemble.py` copies them to `skills/`.

**Tech Stack:** Python 3, pytest, ChromaDB/bge-small RAG (`rag/build.py`), markdown skills.

## Global Constraints

- Package rooting: run pytest from INSIDE the repo (`cd amaterasu && python3 -m pytest agent/tests`). `conftest.py` roots imports; no `PYTHONPATH`.
- Deterministic-code-first: NO new LLM phase. Flow alignment is deterministic code.
- Source of truth for skills is `arsenal/skills/` (NOT `skills/`, which `assemble.py` regenerates). Never hand-edit `skills/`.
- Skill frontmatter keys (match existing `arsenal/skills/idor-hunting/SKILL.md`): `name`, `description`, `capability_id`, `doc_id`, `category`, `vuln_class`, `impact_tier`, `decision`, `canonical`, `sources`, `tags`.
- Recon-skills source root: `/home/lucas/projects/bug-bounty/recon-skills/`.
- After any skill content change run `python3 -m amaterasu.rag.build ingest` from the PARENT dir before the RAG retrieval test.
- Full suite must stay green: `python3 -m pytest {agent,arsenal,rag,plugin}/tests`.

---

### Task 1: Refresh the 5 existing reference playbooks

**Files:**
- Modify: `arsenal/skills/recon-playbook/SKILL.md`
- Modify: `arsenal/skills/pentest-playbook/SKILL.md`
- Modify: `arsenal/skills/attack-patterns-reference/SKILL.md`
- Modify: `arsenal/skills/cross-wave-delta-analysis/SKILL.md`
- Modify: `arsenal/skills/sector-intel-reference/SKILL.md`
- Test: `agent/tests/test_reference_skills.py` (create)

**Interfaces:**
- Consumes: `personas.load_skill(name)`, `personas._REFERENCE_ONLY`.
- Produces: refreshed skill bodies; a test asserting each keeps its frontmatter and gained the merged sections.

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_reference_skills.py
from pathlib import Path
from amaterasu.agent.config import SKILLS_DIR

REFRESHED = {
    "recon-playbook": ["Optimal Threading Limits", "UA Rotation", "Rate Limiting Evasion"],
    "pentest-playbook": ["Pivot Triggers", "3-Attempt Rule", "Lateral Discovery Checklist"],
    "attack-patterns-reference": ["Severity"],
    "cross-wave-delta-analysis": ["Delta"],
    "sector-intel-reference": ["Sector"],
}

def test_reference_playbooks_have_frontmatter_and_merged_sections():
    for name, markers in REFRESHED.items():
        body = (Path(SKILLS_DIR) / name / "SKILL.md").read_text(encoding="utf-8")
        assert body.startswith("---"), f"{name} lost its frontmatter"
        assert "capability_id:" in body.split("---", 2)[1], f"{name} missing capability_id"
        for m in markers:
            assert m.lower() in body.lower(), f"{name} missing merged section: {m}"
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest agent/tests/test_reference_skills.py -v`
Expected: FAIL — merged section markers absent.

- [ ] **Step 3: Merge source content into each skill**

For each `name`: open `arsenal/skills/<name>/SKILL.md` and the recon-skills source (`recon-skills/meta/<name>/SKILL.md`; `sector-intel-reference` ← `recon-skills/meta/sector-recon-methodology/SKILL.md` — merge, don't duplicate the standalone in Task 2). Transform rules:
1. KEEP the amaterasu frontmatter block verbatim (`capability_id`, `vuln_class`, etc.).
2. Append the recon-skills source path to the frontmatter `sources:` list (e.g. `  - recon-skills/meta/recon-playbook`).
3. Append the source's richer sections that amaterasu lacks — for `recon-playbook`: the "Optimal Threading Limits" table, "UA Rotation" block, "Rate Limiting Evasion" block; for `pentest-playbook`: "Pivot Triggers — Know When to Switch Vectors", "The 3-Attempt Rule", "Lateral Discovery Checklist", "Anti-Pattern: The Brute Force Trap".
4. Strip agentiko-worker-specific paths (`/root/output/...`) and rewrite to generic (`<workdir>/...`).
5. Do NOT remove existing amaterasu content — additive merge only.

- [ ] **Step 4: Run test to verify it passes**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest agent/tests/test_reference_skills.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add arsenal/skills/recon-playbook/SKILL.md arsenal/skills/pentest-playbook/SKILL.md arsenal/skills/attack-patterns-reference/SKILL.md arsenal/skills/cross-wave-delta-analysis/SKILL.md arsenal/skills/sector-intel-reference/SKILL.md agent/tests/test_reference_skills.py
git commit -m "feat(skills): refresh 5 reference playbooks with recon-skills empirical content"
```

---

### Task 2: Add docker-privesc + sector-recon-methodology reference skills

**Files:**
- Create: `arsenal/skills/docker-privesc/SKILL.md`
- Create: `arsenal/skills/sector-recon-methodology/SKILL.md`
- Modify: `agent/personas.py:51` (`_REFERENCE_ONLY` set — add both dir names)
- Modify: `arsenal/skills/rce-injection/SKILL.md` (append "See also" → docker-privesc)
- Modify: `arsenal/skills/cloud-attack/SKILL.md` (append "See also" → docker-privesc)
- Test: `agent/tests/test_reference_skills.py` (extend)

**Interfaces:**
- Consumes: `personas._REFERENCE_ONLY`, `personas.auto_inject_skills()`, `personas.emittable_classes()`.
- Produces: two new reference-only skill dirs that do NOT break the reachability guarantee.

- [ ] **Step 1: Write the failing test**

```python
# append to agent/tests/test_reference_skills.py
from amaterasu.agent import personas

def test_new_reference_skills_exist_and_are_reference_only():
    for name in ("docker-privesc", "sector-recon-methodology"):
        p = Path(SKILLS_DIR) / name / "SKILL.md"
        assert p.exists(), f"{name} skill missing"
        assert name in personas._REFERENCE_ONLY, f"{name} must be reference-only"
    # reference-only skills are exempt from auto-inject, so they never break reachability
    assert "docker-privesc" not in personas.auto_inject_skills()

def test_rce_and_cloud_link_docker_privesc():
    for host in ("rce-injection", "cloud-attack"):
        body = (Path(SKILLS_DIR) / host / "SKILL.md").read_text(encoding="utf-8")
        assert "docker-privesc" in body, f"{host} should reference docker-privesc"
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest agent/tests/test_reference_skills.py -k "new_reference or docker_privesc" -v`
Expected: FAIL — dirs and links absent.

- [ ] **Step 3: Create the two skills + wire references**

Create `arsenal/skills/docker-privesc/SKILL.md` — copy the body of `recon-skills/infra/docker-privesc/SKILL.md`, replace its frontmatter with:

```yaml
---
name: docker-privesc
description: "Escalation reference: turn container/RCE access into host/container privilege escalation. Pull via rag_search after an RCE or cloud-exec foothold."
capability_id: docker-privesc
doc_id: docker-privesc
category: infra
vuln_class: privesc
impact_tier: 1
decision: reference
canonical: recon-skills/infra/docker-privesc
sources:
  - recon-skills/infra/docker-privesc
tags: [privesc, container, docker, escalation, post-exploitation]
---
```

Create `arsenal/skills/sector-recon-methodology/SKILL.md` from `recon-skills/meta/sector-recon-methodology/SKILL.md` with frontmatter `category: meta`, `vuln_class: recon`, `decision: reference`, `canonical: recon-skills/meta/sector-recon-methodology`.

Add both names to the `_REFERENCE_ONLY` frozenset in `agent/personas.py` (the block starting line 51), on the methodology-docs line:

```python
    "browser-automation", "cross-wave-delta-analysis", "framework-specific-hunting",
    "docker-privesc", "sector-recon-methodology",
```

Append to the end of `arsenal/skills/rce-injection/SKILL.md` and `arsenal/skills/cloud-attack/SKILL.md`:

```markdown

## See also
- **docker-privesc** — after landing RCE / container exec, escalate to host or sibling containers (`rag_search "docker-privesc"`).
```

- [ ] **Step 4: Run test to verify it passes**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest agent/tests/test_reference_skills.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add arsenal/skills/docker-privesc arsenal/skills/sector-recon-methodology agent/personas.py arsenal/skills/rce-injection/SKILL.md arsenal/skills/cloud-attack/SKILL.md agent/tests/test_reference_skills.py
git commit -m "feat(skills): add docker-privesc + sector-recon-methodology reference skills"
```

---

### Task 3: Promote the `jwt` vuln class

**Files:**
- Create: `arsenal/skills/jwt-attack/SKILL.md`
- Modify: `agent/vuln_catalog.py:15` (`CATALOG` — add `jwt`)
- Modify: `agent/personas.py:250` (`TRIAGE_TECH_RULES` — add jwt rule)
- Modify: `agent/personas.py:24` (`_SKILL_ALIASES` — `jwt` → `jwt-attack`)
- Modify: `agent/fingerprint.py` (detect a JWT-shaped token → append `"jwt"` to `server["tech"]`)
- Test: `agent/tests/test_jwt_promotion.py` (create)

**Interfaces:**
- Consumes: `vuln_catalog.CATALOG`, `personas.TRIAGE_TECH_RULES`, `personas.skill_dir_for`, `personas.tech_signals`, `fingerprint.fingerprint` output shape (`{"server": {"tech": [...], "headers": {...}}}`).
- Produces: class token `jwt`, skill dir `jwt-attack`, tech-conditional emit on a `jwt` fingerprint token; `skill_dir_for("jwt") == "jwt-attack"`.

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_jwt_promotion.py
from amaterasu.agent import personas
from amaterasu.agent.vuln_catalog import CATALOG, normalize_vuln_class
from amaterasu.agent import fingerprint as fp_mod

def test_jwt_in_catalog_and_resolves_to_skill():
    assert "jwt" in CATALOG
    assert personas.skill_dir_for("jwt") == "jwt-attack"

def test_jwt_tech_rule_emits_on_fingerprint_token():
    fp = {"server": {"tech": ["jwt"], "headers": {}}}
    sigs = personas.tech_signals(fp)
    assert any(s["vuln_class"] == "jwt" for s in sigs)

def test_fingerprint_flags_jwt_from_jwt_shaped_cookie():
    # a JWT-shaped Set-Cookie value must add the "jwt" tech token
    header_val = "session=eyJhbGciOiJIUzI1NiJ9.eyJ1c2VyIjoxfQ.abcDEF123"
    assert fp_mod._has_jwt_token({"set-cookie": header_val}) is True
    assert fp_mod._has_jwt_token({"set-cookie": "session=plainvalue"}) is False
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest agent/tests/test_jwt_promotion.py -v`
Expected: FAIL — `jwt` not in CATALOG, `_has_jwt_token` undefined.

- [ ] **Step 3: Implement**

Add to `agent/vuln_catalog.py` `CATALOG` (after the `prompt-injection` line):

```python
    "jwt":                {"skill": "jwt-attack",         "tier": "tech-conditional", "base_conf": 0.5},
```

Add to `agent/personas.py` `TRIAGE_TECH_RULES` list:

```python
    ("jwt", ["jwt", "auth-bypass"], 0.6),
```

Add to `agent/personas.py` `_SKILL_ALIASES` (dir differs from `<class>`/`<class>-hunting` forms only if needed — `jwt-attack` is neither `jwt` nor `jwt-hunting`, so it IS needed):

```python
    "jwt": "jwt-attack",
```

Add JWT detection to `agent/fingerprint.py` (module level + wire into the `server` dict build). Add helper:

```python
_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}")

def _has_jwt_token(headers: dict) -> bool:
    """True if any header value carries a JWT-shaped token (3 base64url segments)."""
    for v in (headers or {}).values():
        for item in (v if isinstance(v, list) else [v]):
            if _JWT_RE.search(str(item or "")):
                return True
    return False
```

Then, where `server = {...}` is assembled in `fingerprint()`, after building `tech`, append the token:

```python
    if _has_jwt_token(headers_all if isinstance(headers_all, dict) else {}):
        tech = list(tech) + ["jwt"]
```

Create `arsenal/skills/jwt-attack/SKILL.md` from `recon-skills/recon/jwt-attack/SKILL.md` with frontmatter: `vuln_class: jwt`, `impact_tier: 1`, `category: web`, `decision: merge`, `canonical: recon-skills/recon/jwt-attack`, `sources: [recon-skills/recon/jwt-attack]`.

- [ ] **Step 4: Run test to verify it passes**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest agent/tests/test_jwt_promotion.py agent/tests/test_personas.py agent/tests/test_fingerprint.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add arsenal/skills/jwt-attack agent/vuln_catalog.py agent/personas.py agent/fingerprint.py agent/tests/test_jwt_promotion.py
git commit -m "feat(hunt): promote jwt vuln class with fingerprint detection + tech rule"
```

---

### Task 4: Dedicated per-framework skills (laravel / nodejs / nextjs / springboot)

**Files:**
- Create: `arsenal/skills/hunt-laravel/SKILL.md`, `arsenal/skills/hunt-nodejs/SKILL.md`, `arsenal/skills/hunt-nextjs/SKILL.md`, `arsenal/skills/hunt-springboot/SKILL.md`
- Modify: `agent/vuln_catalog.py` (`CATALOG` — 4 classes)
- Modify: `agent/personas.py` (`TRIAGE_TECH_RULES` — 4 rules; `_SKILL_ALIASES` — 4 dir maps)
- Modify: `agent/fingerprint.py` (`_SERVER_FRAMEWORKS` detection for laravel/springboot/express)
- Test: `agent/tests/test_framework_promotion.py` (create)

**Interfaces:**
- Consumes: same routing surfaces as Task 3.
- Produces: classes `laravel`, `nodejs`, `nextjs`, `springboot`; each `skill_dir_for` resolves to `hunt-<name>`; each emits on its fingerprint token. Generic `framework-specific-hunting` stays reference-only as fallback umbrella.

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_framework_promotion.py
from amaterasu.agent import personas
from amaterasu.agent.vuln_catalog import CATALOG

FRAMEWORKS = {
    "laravel": ("hunt-laravel", "laravel"),
    "nodejs": ("hunt-nodejs", "express"),
    "nextjs": ("hunt-nextjs", "next.js"),
    "springboot": ("hunt-springboot", "spring"),
}

def test_framework_classes_in_catalog_and_resolve():
    for cls, (skill_dir, _tok) in FRAMEWORKS.items():
        assert cls in CATALOG, f"{cls} missing from CATALOG"
        assert personas.skill_dir_for(cls) == skill_dir

def test_framework_tech_rules_emit_on_token():
    for cls, (_skill, token) in FRAMEWORKS.items():
        fp = {"server": {"tech": [token], "headers": {}}}
        sigs = personas.tech_signals(fp)
        assert any(s["vuln_class"] == cls for s in sigs), f"{cls} not emitted for {token}"

def test_framework_specific_hunting_stays_reference_only():
    assert "framework-specific-hunting" in personas._REFERENCE_ONLY
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest agent/tests/test_framework_promotion.py -v`
Expected: FAIL — classes absent.

- [ ] **Step 3: Implement**

Add to `CATALOG`:

```python
    "laravel":            {"skill": "hunt-laravel",       "tier": "tech-conditional", "base_conf": 0.5},
    "nodejs":             {"skill": "hunt-nodejs",        "tier": "tech-conditional", "base_conf": 0.4},
    "nextjs":             {"skill": "hunt-nextjs",        "tier": "tech-conditional", "base_conf": 0.4},
    "springboot":         {"skill": "hunt-springboot",    "tier": "tech-conditional", "base_conf": 0.5},
```

Add to `TRIAGE_TECH_RULES` (server frameworks; `next.js`/`nextjs` rule already exists at line 264-265 — ADD `nextjs` as its own class alongside, do not remove the existing ssrf/prototype-pollution emit):

```python
    ("laravel", ["laravel", "sqli", "deserialization", "info-disclosure"], 0.6),
    ("express", ["nodejs", "prototype-pollution", "rce"], 0.5),
    ("spring", ["springboot", "deserialization", "ssrf", "rce"], 0.6),
    ("actuator", ["springboot", "info-disclosure"], 0.7),
    ("nextjs", ["nextjs"], 0.5),
```

Add to `_SKILL_ALIASES`:

```python
    "laravel": "hunt-laravel", "nodejs": "hunt-nodejs",
    "nextjs": "hunt-nextjs", "springboot": "hunt-springboot",
```

Add server-framework detection to `agent/fingerprint.py`. Define a token set and append matches to `tech` from server headers/cookies:

```python
_SERVER_FRAMEWORKS = {
    "laravel": ("laravel", "laravel_session", "x-powered-by: laravel"),
    "express": ("express", "x-powered-by: express"),
    "spring": ("spring", "whitelabel error page"),
    "actuator": ("/actuator",),
}

def _server_framework_tokens(headers: dict, tech: list) -> list[str]:
    blob = " ".join([str(v).lower() for v in (headers or {}).values()]
                    + [str(t).lower() for t in (tech or [])])
    return [name for name, needles in _SERVER_FRAMEWORKS.items()
            if any(n in blob for n in needles)]
```

Wire it where `tech` is finalized in `fingerprint()` (same site as the jwt append from Task 3):

```python
    tech = list(tech) + _server_framework_tokens(
        headers_all if isinstance(headers_all, dict) else {}, tech)
```

Create the 4 skills from `recon-skills/redteam/hunt-{laravel,nodejs,nextjs,springboot}/SKILL.md`, each with amaterasu frontmatter (`vuln_class: <cls>`, `impact_tier: 2`, `category: framework`, `decision: merge`, `canonical`/`sources` = the recon-skills path).

- [ ] **Step 4: Run test to verify it passes**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest agent/tests/test_framework_promotion.py agent/tests/test_personas.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add arsenal/skills/hunt-laravel arsenal/skills/hunt-nodejs arsenal/skills/hunt-nextjs arsenal/skills/hunt-springboot agent/vuln_catalog.py agent/personas.py agent/fingerprint.py agent/tests/test_framework_promotion.py
git commit -m "feat(hunt): dedicated laravel/nodejs/nextjs/springboot classes + server-framework fingerprint"
```

---

### Task 5: Flow alignment — deterministic lateral-discovery pivot + 3-attempt rule

**Files:**
- Modify: `agent/config.py` (add `LEAD_ATTEMPT_CAP`, `LATERAL_SIBLING_PATHS`)
- Modify: `agent/pivots.py` (add `lateral_discovery(parent)` generator)
- Modify: `agent/orchestrator.py` (wire the cap → lateral pivot at the no-progress site)
- Test: `agent/tests/test_pivots.py` (extend)

**Interfaces:**
- Consumes: `pivots.make_lead`, `pivots.Lead`, `config.LEAD_ATTEMPT_CAP`.
- Produces: `pivots.lateral_discovery(parent: Lead) -> list[Lead]` — sibling-path leads derived deterministically from the pentest-playbook "Lateral Discovery Checklist" (parent dir siblings, admin/api variants), depth+1, `case="pivot"`.

- [ ] **Step 1: Write the failing test**

```python
# append to agent/tests/test_pivots.py
from amaterasu.agent import pivots as pivots_mod
from amaterasu.agent import config

def test_lateral_discovery_emits_sibling_leads():
    parent = pivots_mod.make_lead(
        url="https://t.example/api/users/5/profile", host="t.example",
        vuln_class="idor", case="ranked", depth=0)
    leads = pivots_mod.lateral_discovery(parent)
    urls = {l.url for l in leads}
    # sibling admin/api surface derived from the parent path
    assert any("/admin" in u for u in urls)
    assert all(l.depth == parent.depth + 1 for l in leads)
    assert all(l.case == "pivot" for l in leads)
    assert all(l.host == parent.host for l in leads)

def test_lead_attempt_cap_is_configured():
    assert isinstance(config.LEAD_ATTEMPT_CAP, int) and config.LEAD_ATTEMPT_CAP >= 1
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest agent/tests/test_pivots.py -k "lateral or attempt_cap" -v`
Expected: FAIL — `lateral_discovery` / `LEAD_ATTEMPT_CAP` undefined.

- [ ] **Step 3: Implement**

Add to `agent/config.py`:

```python
# pentest-playbook "3-attempt rule": after this many no-progress hunts on ONE lead,
# stop retrying it and emit deterministic lateral-discovery pivots instead.
LEAD_ATTEMPT_CAP = 3
# sibling surface the lateral-discovery checklist probes when a lead is exhausted.
LATERAL_SIBLING_PATHS = ("/admin", "/api", "/internal", "/debug", "/.git/config")
```

Add to `agent/pivots.py` (after `extract_pivots`):

```python
def lateral_discovery(parent: Lead) -> list[Lead]:
    """Deterministic 'lateral discovery checklist' (pentest-playbook): when a lead is
    exhausted, spawn sibling-surface leads on the same host — parent-dir siblings and
    the standard admin/api/debug variants — so the hunt pivots vector instead of
    brute-forcing one dead lead. Scope + dedup are enforced at Worklist.push."""
    out: list[Lead] = []
    try:
        pr = _urlparse(parent.url)
        base = f"{pr.scheme}://{pr.netloc}"
        for sib in config.LATERAL_SIBLING_PATHS:
            out.append(make_lead(url=base + sib, host=parent.host, vuln_class="",
                                 case="pivot", depth=parent.depth + 1))
    except Exception:
        return []
    return out
```

Wire into `agent/orchestrator.py`: at the no-progress accounting site (the `_next_no_progress` result is stored back to `no_progress`, around line 1028 loop body), when a single lead's own attempt count reaches `config.LEAD_ATTEMPT_CAP`, push `pivots_mod.lateral_discovery(lead)` into the worklist once and mark the lead tested. Concretely, track a per-lead-key attempt dict alongside `no_progress` and, after `_process_hunt_result`, add:

```python
            _attempts[lk] = _attempts.get(lk, 0) + 1
            if _attempts[lk] >= config.LEAD_ATTEMPT_CAP and not _lateraled.get(lk):
                _lateraled[lk] = True
                for _lat in pivots_mod.lateral_discovery(lead):
                    worklist.push(_lat)
```

(initialize `_attempts: dict[str, int] = {}` and `_lateraled: dict[str, bool] = {}` next to `no_progress = 0` at line 1028).

- [ ] **Step 4: Run test to verify it passes**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest agent/tests/test_pivots.py -v`
Expected: PASS.

- [ ] **Step 5: Run the full agent suite (integration guard for the orchestrator wiring)**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest agent/tests -q`
Expected: PASS (no regression from the orchestrator edit).

- [ ] **Step 6: Commit**

```bash
git add agent/config.py agent/pivots.py agent/orchestrator.py agent/tests/test_pivots.py
git commit -m "feat(flow): wire pentest-playbook 3-attempt rule + lateral-discovery pivots"
```

---

### Task 6: RAG re-ingest + retrieval verification + full suite

**Files:**
- Test: `agent/tests/test_reference_skills.py` (extend with a retrieval smoke)
- No source changes — this task rebuilds the index and gates the whole spec.

**Interfaces:**
- Consumes: `rag/build.py` CLI (`ingest`, `query`).

- [ ] **Step 1: Rebuild the index**

Run (from PARENT dir): `cd /home/lucas/projects/bug-bounty && python3 -m amaterasu.rag.build ingest`
Expected: ingest completes; new skills indexed.

- [ ] **Step 2: Write the retrieval test**

```python
# append to agent/tests/test_reference_skills.py
import subprocess, sys

def test_new_skills_are_rag_retrievable():
    # docker-privesc + jwt-attack must be reachable via rag_search
    out = subprocess.run(
        [sys.executable, "-m", "amaterasu.rag.build", "query",
         "docker container escape privilege escalation", "--source", "arsenal", "--k", "8"],
        cwd="/home/lucas/projects/bug-bounty", capture_output=True, text=True)
    assert "docker-privesc" in out.stdout.lower()
```

- [ ] **Step 3: Run the retrieval test**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest agent/tests/test_reference_skills.py -k rag_retrievable -v`
Expected: PASS.

- [ ] **Step 4: Full cross-package suite**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest {agent,arsenal,rag,plugin}/tests -q`
Expected: all green.

- [ ] **Step 5: Re-assemble the plugin (regenerate `skills/` from `arsenal/skills/`)**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m amaterasu.plugin.assemble`
Expected: prints the new skill count (was 66 → +7 new dirs).

- [ ] **Step 6: Commit**

```bash
git add agent/tests/test_reference_skills.py
git commit -m "test(rag): verify promoted + reference skills are retrievable; re-assemble plugin"
```

---

## Self-Review

- **Spec coverage:** A1 refresh (Task 1) ✓; docker-privesc + sector-recon-methodology (Task 2) ✓; A2 flow alignment / 3-attempt + lateral pivot (Task 5) ✓; A3 new-class promotion jwt+frameworks (Tasks 3-4) ✓; A4 RAG re-ingest + tests (Task 6) ✓.
- **Placeholder scan:** every code step shows real code; skill-content steps give exact frontmatter + source path + transform rules (authoring, not placeholders).
- **Type consistency:** `skill_dir_for`, `tech_signals`, `TRIAGE_TECH_RULES` (3-tuple `(needle, [classes], conf)`), `make_lead`/`Lead` signatures, `CATALOG` entry shape all match the read source. `_has_jwt_token(headers: dict) -> bool`, `_server_framework_tokens(headers, tech) -> list[str]`, `lateral_discovery(parent: Lead) -> list[Lead]` are used consistently across their tasks.
- **Open spec question resolved:** `sector-recon-methodology` stands alone (Task 2) AND its content is merged into `sector-intel-reference` (Task 1) — the two serve different roles (procedural methodology vs data reference); `framework-specific-hunting` kept as reference-only umbrella (Task 4 test asserts it).
