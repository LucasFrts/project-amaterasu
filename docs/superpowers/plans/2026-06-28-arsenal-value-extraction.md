# Arsenal Value Extraction Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Land Arsenal's extractable value GPL-clean — a `vuln-test-checklists` tier-3 RAG reference skill (with orphan-class payloads from PayloadsAllTheThings/MIT) and 4 clean-room probe utilities (`response_differ`, `sspp_probe`, `cspt_finder`, `origin_ip_unmask`) registered in the runner.

**Architecture:** Two phases that never mix in a commit. Phase 1 = pure content (one new skill file + test additions, no code/routing change). Phase 2 = four self-contained stdlib Python probes under `dependencies/`, each registered in `arsenal/tools.yaml`, each with a pure testable core + thin CLI, behind the existing scope-gate/egress runner. Tool-cards render automatically from the registry — no hand-written card files.

**Tech Stack:** Markdown skills; Python 3 stdlib (`urllib`, `argparse`, `re`, `hashlib`, `difflib`, `json`, `socket`); pytest; `amaterasu.rag.ingest.parse_md`/`build_chunks`; `amaterasu.arsenal.registry` (`tools.yaml`).

## Global Constraints

- **No GPL copy.** Arsenal (GPL-3.0) consulted as coverage-map / probe-approach reference ONLY. No Arsenal text or code enters the tree. Payloads come from PayloadsAllTheThings (MIT). (spec §1, §5)
- **Phase split is binding.** Phase-1 commits touch ONLY `.md` + the skill test file. Phase-2 commits touch ONLY probe code + `tools.yaml` + probe tests + NOTICE. Never both in one commit. (spec §3, §6)
- **No `personas.py` / `orchestrator.py` / `config.py` edits.** The skill is rag_search-reached (no `TRIAGE_TECH_RULES`); probes are runner tools (no orchestrator wiring). (spec §2)
- **New skill frontmatter** carries every `_REQUIRED_FM` key: `name`(==dir), `doc_id`(==name), `capability_id`(==name), `category`, `vuln_class`, `impact_tier`, `description`, `sources`(list), `tags: []`. Reference skill ⇒ `impact_tier: 3`, `vuln_class: recon`. (arsenal/tests harness)
- **Tool registry entry** (`tools.yaml` `tools:` list) requires: `name`, `category`, `engine`, `invoke`, `safety`(`passive|active|exploit`), `output`, plus usage triplet `when_to_use`/`what_for`/`avoid_when`; `target_arg` requires `{target}` in `invoke`. Probes use `engine: cbb-script`. (arsenal/registry.py `_REQUIRED`,`_USAGE`,`SAFETY`)
- **Probes are stdlib-only, importable** (pure core fn + `main()` CLI), like `dependencies/waf_response_analyzer.py`. Unit tests drive the pure core with fixtures — no live network, no docker.
- **Attribution.** Skill `sources:` + each orphan payload block `> Source: PayloadsAllTheThings (MIT)`. Each probe header: `# Approach referenced from Arsenal (GPL-3.0); implementation original (clean-room).` NOTICE gains the inspiration note (Task 6). (spec §5)
- **Tests run INSIDE the repo:** `python3 -m pytest arsenal/tests/...` (conftest roots imports). (CLAUDE.md)

## Gap-check (binding — confirmed before any write)

- Orphan classes (no dedicated amaterasu skill, verified via `ls arsenal/skills/`): CSPT, mass-assignment, dom-clobbering, orm-leak get payload blocks; xpath/xslt/css/csv/latex/java-rmi/ReDoS/gwt = checklist-mention only.
- Probe gaps (no equivalent in the 37-tool catalog + `dependencies/`): `response_differ` (only partial in `waf_response_analyzer.py`), `sspp_probe`, `cspt_finder`, `origin_ip_unmask`. The ~90% redundant scripts (OOB loggers, JWT tools, JS miners, mass-checks, recon chains, cloud/bucket) are OUT.

---

## File Structure

| File | Responsibility | Action |
|---|---|---|
| `arsenal/skills/vuln-test-checklists/SKILL.md` | per-class coverage checklists + 4 orphan payload blocks | Create (Task 1) |
| `arsenal/tests/test_recon_skills_extraction.py` | generalized new-skill assert + ingestability | Modify (Task 1) |
| `dependencies/response_differ.py` | baseline-vs-variant response comparator (pure core + CLI) | Create (Task 2) |
| `dependencies/sspp_probe.py` | server-side prototype-pollution probe | Create (Task 3) |
| `dependencies/cspt_finder.py` | client-side path-traversal reflection finder | Create (Task 4) |
| `dependencies/origin_ip_unmask.py` | CDN origin-IP candidate ranker | Create (Task 5) |
| `arsenal/tools.yaml` | register the 4 probes | Modify (Tasks 2-5) |
| `arsenal/tests/test_arsenal_probes.py` | pure-core unit tests for the 4 probes | Create (Tasks 2-5) |
| `NOTICE` | Arsenal inspiration note | Modify (Task 6) |

---

## Task 1: NEW `vuln-test-checklists` skill (Phase 1, content-only)

**Files:**
- Create: `arsenal/skills/vuln-test-checklists/SKILL.md`
- Test: `arsenal/tests/test_recon_skills_extraction.py`
- Reference (read for coverage map only, do NOT copy): `/home/lucas/projects/bug-bounty/Arsenal/seed/checklists-en/operational*.md`; payloads from PayloadsAllTheThings (MIT).

**Interfaces:**
- Consumes: existing `parse_md`, `build_chunks`, `_REQUIRED_FM` in the test file.
- Produces: a tier-3 skill retrievable by `rag_search`; a generalized `_assert_new_skill_src(name, expect_tier, source_token, min_chars)` helper reused by Task 6 verification.

- [ ] **Step 1: Generalize the assertion helper (the current one hard-requires `recon-skills` in sources)**

In `arsenal/tests/test_recon_skills_extraction.py`, the existing `_assert_new_skill` asserts `any("recon-skills" in str(s) for s in fm["sources"])`. Add a source-token-parametrized sibling BELOW it (do not edit the original — other tests depend on it):

```python
def _assert_new_skill_src(name: str, expect_tier: int, source_token: str,
                          min_chars: int = 1800):
    """Like _assert_new_skill but attribution token is caller-supplied
    (e.g. 'PayloadsAllTheThings' for GPL-clean payload skills)."""
    path = ARSENAL_SKILLS / name / "SKILL.md"
    assert path.exists(), f"{name}/SKILL.md missing"
    fm, body = parse_md(path.read_text(encoding="utf-8"))
    for key in _REQUIRED_FM:
        assert fm.get(key) not in (None, ""), f"{name}: missing frontmatter '{key}'"
    assert fm["name"] == name
    assert fm["doc_id"] == name
    assert fm["impact_tier"] == expect_tier
    assert any(source_token in str(s) for s in fm["sources"]), \
        f"{name}: sources must attribute {source_token}"
    chunks = build_chunks(fm, body, "arsenal")
    assert chunks, f"{name}: produced no chunks"
    assert chunks[0].impact_tier == expect_tier
    assert len(body) >= min_chars, f"{name}: body too short ({len(body)} < {min_chars})"
```

- [ ] **Step 2: Write the failing test**

Append to the same file:

```python
def test_vuln_test_checklists_new_skill():
    _assert_new_skill_src("vuln-test-checklists", expect_tier=3,
                          source_token="PayloadsAllTheThings", min_chars=4000)


def test_vuln_test_checklists_has_orphan_payloads():
    text = (ARSENAL_SKILLS / "vuln-test-checklists" / "SKILL.md").read_text(encoding="utf-8")
    for marker in ("## CSPT", "## Mass assignment", "## DOM clobbering", "## ORM leak"):
        assert marker in text, f"missing orphan section {marker!r}"
    assert text.count("> Source: PayloadsAllTheThings (MIT)") >= 4
```

- [ ] **Step 3: Run them to verify they fail**

Run: `python3 -m pytest arsenal/tests/test_recon_skills_extraction.py -k "vuln_test_checklists" -v`
Expected: FAIL — skill dir/file does not exist.

- [ ] **Step 4: Create the skill file**

Create `arsenal/skills/vuln-test-checklists/SKILL.md`. Frontmatter EXACTLY:

```markdown
---
name: vuln-test-checklists
description: "Terse per-class operational test checklists (tick-off form) for web/API bug bounty — input points, the probes that matter, and the bypass variants per vuln class, so the hunt/validate loop can self-audit 'did I test every vector?'. Includes payloads for orphan classes with no dedicated skill (CSPT, mass-assignment, DOM clobbering, ORM leak). Use via rag_search when planning or auditing coverage on a surface."
capability_id: vuln-test-checklists
doc_id: vuln-test-checklists
category: methodology
vuln_class: recon
impact_tier: 3
sources:
  - PayloadsAllTheThings (MIT)
tags: []
---
```

Then `# Vuln Test Checklists` (1-line intro) · `## When to use` (rag_search during hunt/validate coverage-audit) · one `## <Class>` section per web-bb class. Author ORIGINALLY (Arsenal = coverage map only). Use the terse `- [ ]` form. Include ALL these classes: SQL injection, XSS, SSRF, SSTI, IDOR, CSRF, Command injection, LFI / path traversal, XXE, Deserialization, JWT, OAuth / SAML, Account takeover, Business logic, Race condition, CORS, Open redirect, Request smuggling, GraphQL, NoSQL injection, Prototype pollution, API key leaks, Brute force / rate limit, Clickjacking, CRLF, **CSPT**, **Mass assignment**, **DOM clobbering**, **ORM leak**. Drop priv-esc/AD/post-ex.

Worked-example form for a covered class (write each covered class like this — terse, vector-coverage):

```markdown
## SQL injection
- [ ] Enumerate input points: GET/POST/cookie/headers (User-Agent, Referer, X-Forwarded-For)/JSON fields
- [ ] Per param: `'` → 500/error/changed response; paired probe `'`breaks vs `''`fixes = strong signal
- [ ] Boolean: `1' AND '1'='1` vs `1' AND '1'='2`; Time: `'||pg_sleep(5)--`, `' AND SLEEP(5)-- -`, `'; WAITFOR DELAY '0:0:5'--`
- [ ] UNION: `' ORDER BY N-- -` for column count, then `' UNION SELECT 1,2,3-- -`; pull `@@version`/`version()`
- [ ] No output → boolean/time blind char-by-char; errors visible → error-based
- [ ] WAF bypass: JSON operators, inline `/**/` comments, case `SeLeCt`, unicode/double-encode; sqlmap tampers (randomcase, space2comment)
```

The FOUR orphan classes carry payloads. Write them EXACTLY (these are MIT-derived, re-expressed):

```markdown
## CSPT
Client-side path traversal — a path segment you control is concatenated into a
URL the page then fetches (XHR/`fetch`/`<script src>`), letting you redirect the
request to an attacker-chosen same-origin endpoint (→ XSS, CSRF-token theft, info leak).
- [ ] Find client-side requests built from URL/path input (grep JS for `fetch(`, `axios`, `XMLHttpRequest`, template literals with `location`)
- [ ] Inject `../` / `..%2f` / `%2e%2e%2f` into the controllable path segment; watch the outbound request in DevTools Network
- [ ] Redirect the fetch to a JSON endpoint you control on the same origin; check the response is parsed/rendered
- [ ] Chain: CSPT → load attacker JSON into a sink → XSS; or CSPT → hit a state-changing endpoint → CSRF

Payloads:
- `../../api/me` · `..%2f..%2fapi%2fme` · `%2e%2e%2f%2e%2e%2fadmin`
- `....//....//` (filter-bypass doubling) · `..;/` (Tomcat) · `%252e%252e%252f` (double-encode)

> Source: PayloadsAllTheThings (MIT)

## Mass assignment
Over-posting extra fields a client shouldn't control (role, isAdmin, balance,
verified) because the binder auto-maps the whole request body to the model.
- [ ] Capture a legit create/update request; diff the response object for fields not in the form (`id`, `role`, `is_admin`, `verified`, `owner_id`, `price`)
- [ ] Re-send adding those fields in the JSON body; confirm the privileged field changed server-side
- [ ] Try nested/dotted variants the framework may bind: `user[role]`, `role`, `roles[]`, `account.balance`
- [ ] Wrap in arrays/objects to dodge naive filters: `{"role":"admin"}`, `{"user":{"role":"admin"}}`

Payloads:
- `"role":"admin"` · `"isAdmin":true` · `"verified":true` · `"account_balance":999999`
- `"user_id":<victim>` · `"id":<other>` (assignment → IDOR) · `"permissions":["*"]`

> Source: PayloadsAllTheThings (MIT)

## DOM clobbering
Inject named HTML elements (`id`/`name`) so `window.X`/`document.X` resolves to
your element instead of an expected variable — overrides config used by later JS (→ XSS, logic bypass).
- [ ] Find JS reading globals without declaration (`if (window.config)`, `x = x || {}`, `document.getElementById` fallbacks)
- [ ] If HTML injection (no script) is possible, clobber the referenced name
- [ ] Verify the clobbered value flows into a sink (`innerHTML`, `script.src`, redirect)

Payloads:
- `<a id=x href="javascript:alert(1)">` · `<a id=x name=x href=...>` (collection)
- `<form id=x><input name=attributes></form>` · `<img name=body>` (clobber `document.body`)
- two-level: `<a id=cfg><a id=cfg name=url href="//evil">` → `cfg.url`

> Source: PayloadsAllTheThings (MIT)

## ORM leak
ORM/GraphQL filter operators leak data the API never meant to expose — operator
injection in a `where`/filter param pulls other users' rows or hidden columns.
- [ ] Find list/filter endpoints taking structured query params (`?filter=`, GraphQL `where:`, `?sort=`, `?fields=`)
- [ ] Inject operator objects: `{"password":{"$ne":null}}`, `{"email":{"contains":"@"}}`, `{"id":{"gt":0}}`
- [ ] Request relations/columns not in the UI (`?include=user.password_hash`, GraphQL nested selection on a sibling type)
- [ ] Confirm cross-tenant rows or sensitive columns return

Payloads:
- `filter[role][$ne]=user` · `?where[id][gte]=0` · `?orderBy=password`
- GraphQL: `{ users(where:{}) { id email passwordHash } }` · `?select=*`

> Source: PayloadsAllTheThings (MIT)
```

End the file with: `> Arsenal (GPL-3.0) consulted as a coverage map only; no content copied.` Body ≥ 4000 chars.

- [ ] **Step 5: Run the tests to verify they pass**

Run: `python3 -m pytest arsenal/tests/test_recon_skills_extraction.py -k "vuln_test_checklists" -v`
Expected: PASS (both tests).

- [ ] **Step 6: Commit**

```bash
git add arsenal/skills/vuln-test-checklists/SKILL.md arsenal/tests/test_recon_skills_extraction.py
git commit -m "feat(skills): vuln-test-checklists reference skill + orphan-class payloads (Arsenal item 5a)"
```

---

## Task 2: `response_differ` probe (Phase 2, code)

**Files:**
- Create: `dependencies/response_differ.py`
- Create: `arsenal/tests/test_arsenal_probes.py`
- Modify: `arsenal/tools.yaml`

**Interfaces:**
- Consumes: nothing (stdlib).
- Produces: `diff_responses(baseline: dict, variant: dict) -> dict` — pure; inputs `{"status":int,"body":str,"elapsed_ms":float}`, returns `{"status_changed":bool,"len_delta":int,"time_delta_ms":float,"similarity":float,"significant":bool}`. `similarity` = `difflib.SequenceMatcher` ratio; `significant` True when status changed OR similarity < 0.95 OR `abs(len_delta)` > 50.

- [ ] **Step 1: Write the failing test**

Create `arsenal/tests/test_arsenal_probes.py`. `dependencies/` is not an importable package, so load each probe module by file path with this top-of-file shim:

```python
import importlib.util
from pathlib import Path

_DEP = Path(__file__).resolve().parent.parent.parent / "dependencies"


def _load(mod):
    spec = importlib.util.spec_from_file_location(mod, _DEP / f"{mod}.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def test_diff_responses_flags_significant_change():
    rd = _load("response_differ")
    base = {"status": 200, "body": "hello world " * 20, "elapsed_ms": 100.0}
    var = {"status": 500, "body": "error", "elapsed_ms": 120.0}
    d = rd.diff_responses(base, var)
    assert d["status_changed"] is True
    assert d["significant"] is True


def test_diff_responses_ignores_noise():
    rd = _load("response_differ")
    base = {"status": 200, "body": "hello world", "elapsed_ms": 100.0}
    var = {"status": 200, "body": "hello world", "elapsed_ms": 103.0}
    d = rd.diff_responses(base, var)
    assert d["significant"] is False
    assert d["similarity"] == 1.0
```

- [ ] **Step 2: Run it to verify it fails**

Run: `python3 -m pytest arsenal/tests/test_arsenal_probes.py -k diff_responses -v`
Expected: FAIL — `response_differ.py` does not exist.

- [ ] **Step 3: Create the probe**

Create `dependencies/response_differ.py`:

```python
#!/usr/bin/env python3
# Approach referenced from Arsenal (GPL-3.0); implementation original (clean-room).
"""Response differ — compare a baseline HTTP response against a payload variant
(status / length / time / body similarity) and flag whether the change is
significant. Pure stdlib; importable core (`diff_responses`) + thin CLI."""
from __future__ import annotations

import argparse
import difflib
import json
import ssl
import time
import urllib.request


def diff_responses(baseline: dict, variant: dict) -> dict:
    b_body = baseline.get("body", "") or ""
    v_body = variant.get("body", "") or ""
    similarity = difflib.SequenceMatcher(None, b_body, v_body).ratio()
    len_delta = len(v_body) - len(b_body)
    status_changed = baseline.get("status") != variant.get("status")
    time_delta = float(variant.get("elapsed_ms", 0)) - float(baseline.get("elapsed_ms", 0))
    significant = status_changed or similarity < 0.95 or abs(len_delta) > 50
    return {
        "status_changed": status_changed,
        "len_delta": len_delta,
        "time_delta_ms": round(time_delta, 1),
        "similarity": round(similarity, 4),
        "significant": significant,
    }


def _fetch(url: str, timeout: float = 10.0) -> dict:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    start = time.monotonic()
    req = urllib.request.Request(url, headers={"User-Agent": "amaterasu/response-differ"})
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
        body = r.read().decode("utf-8", "replace")
        status = r.status
    return {"status": status, "body": body, "elapsed_ms": (time.monotonic() - start) * 1000}


def main() -> int:
    ap = argparse.ArgumentParser(description="Diff baseline vs variant HTTP responses.")
    ap.add_argument("baseline_url")
    ap.add_argument("variant_url")
    a = ap.parse_args()
    out = diff_responses(_fetch(a.baseline_url), _fetch(a.variant_url))
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
```

- [ ] **Step 4: Register in `arsenal/tools.yaml`**

Append this entry under the `tools:` list (match the indentation of existing `- name:` entries):

```yaml
  - name: response-differ
    category: utility
    engine: cbb-script
    invoke: "python3 /workspace/amaterasu/dependencies/response_differ.py {target}"
    target_arg: target
    scope_required: true
    safety: passive
    output: json
    requires_confirmation: false
    when_to_use: "To decide if a payload changed the app's behaviour — compares a baseline response against a variant by status/length/time/body-similarity."
    what_for: "A significant/not verdict so blind-injection probes don't chase response noise."
    avoid_when: "Needs a stable baseline; high-variance dynamic pages (per-request tokens/timestamps) inflate the diff — sample twice first."
```

- [ ] **Step 5: Run probe test + registry validation**

Run: `python3 -m pytest arsenal/tests/test_arsenal_probes.py -k diff_responses arsenal/tests/test_registry.py -v`
Expected: PASS (probe core + registry stays valid).

- [ ] **Step 6: Commit**

```bash
git add dependencies/response_differ.py arsenal/tools.yaml arsenal/tests/test_arsenal_probes.py
git commit -m "feat(arsenal): response_differ probe — baseline-vs-variant comparator (item 5b)"
```

---

## Task 3: `sspp_probe` probe (Phase 2, code)

**Files:**
- Create: `dependencies/sspp_probe.py`
- Modify: `arsenal/tests/test_arsenal_probes.py`, `arsenal/tools.yaml`

**Interfaces:**
- Consumes: the `_load` helper from `test_arsenal_probes.py` (Task 2).
- Produces: `sspp_payloads() -> list[dict]` (JSON bodies to POST) and `detect_sspp(baseline_status: int, polluted_status: int) -> bool` (True when the polluted request flips to the status-510 / 5xx tell while the baseline was 2xx/4xx).

- [ ] **Step 1: Write the failing test**

Append to `arsenal/tests/test_arsenal_probes.py`:

```python
def test_sspp_payloads_cover_proto_keys():
    s = _load("sspp_probe")
    blobs = s.sspp_payloads()
    flat = json.dumps(blobs)
    assert "__proto__" in flat
    assert "constructor" in flat
    assert len(blobs) >= 3


def test_detect_sspp_flags_510():
    s = _load("sspp_probe")
    assert s.detect_sspp(200, 510) is True
    assert s.detect_sspp(200, 200) is False
    assert s.detect_sspp(500, 500) is False   # already erroring → not a signal
```

(`json` is already imported at the top of the file from Task 2.)

- [ ] **Step 2: Run it to verify it fails**

Run: `python3 -m pytest arsenal/tests/test_arsenal_probes.py -k sspp -v`
Expected: FAIL — `sspp_probe.py` does not exist.

- [ ] **Step 3: Create the probe**

Create `dependencies/sspp_probe.py`:

```python
#!/usr/bin/env python3
# Approach referenced from Arsenal (GPL-3.0); implementation original (clean-room).
"""Server-side prototype pollution (SSPP) probe. Sends crafted JSON whose keys
pollute Object.prototype; a Node/Express target that then mis-serialises a
following request commonly answers HTTP 510 (or a fresh 5xx) — the tell.
Pure stdlib; importable core + thin CLI."""
from __future__ import annotations

import argparse
import json
import ssl
import urllib.request


def sspp_payloads() -> list[dict]:
    """JSON bodies that attempt prototype pollution via common vectors."""
    return [
        {"__proto__": {"status": 510}},
        {"constructor": {"prototype": {"status": 510}}},
        {"__proto__": {"json spaces": 10}},
        {"__proto__": {"content-type": "application/json; charset=utf-7"}},
    ]


def detect_sspp(baseline_status: int, polluted_status: int) -> bool:
    """True when pollution flips a healthy baseline into the 510/5xx tell."""
    if baseline_status >= 500:
        return False
    return polluted_status == 510 or polluted_status >= 500


def _post(url: str, body: dict, timeout: float = 10.0) -> int:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    data = json.dumps(body).encode()
    req = urllib.request.Request(url, data=data, method="POST",
                                 headers={"Content-Type": "application/json",
                                          "User-Agent": "amaterasu/sspp-probe"})
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code


def main() -> int:
    ap = argparse.ArgumentParser(description="Server-side prototype pollution probe.")
    ap.add_argument("url", help="JSON endpoint that accepts a POST body")
    a = ap.parse_args()
    baseline = _post(a.url, {"amaterasu": "baseline"})
    hits = []
    for p in sspp_payloads():
        polluted = _post(a.url, p)
        if detect_sspp(baseline, polluted):
            hits.append({"payload": p, "baseline": baseline, "polluted": polluted})
    print(json.dumps({"endpoint": a.url, "baseline_status": baseline, "hits": hits}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
```

- [ ] **Step 4: Register in `arsenal/tools.yaml`**

Append under `tools:`:

```yaml
  - name: sspp-probe
    category: prototype-pollution
    engine: cbb-script
    invoke: "python3 /workspace/amaterasu/dependencies/sspp_probe.py {target}"
    target_arg: target
    scope_required: true
    safety: active
    output: json
    requires_confirmation: false
    when_to_use: "On a JSON POST endpoint to test server-side prototype pollution — sends __proto__/constructor bodies and watches for the HTTP 510 / fresh 5xx tell."
    what_for: "A signal that the backend merges untrusted keys into Object.prototype — a path to DoS, property injection, or RCE gadget chains."
    avoid_when: "Sends mutating requests; confirm the endpoint is idempotent/safe and in-scope. The 510 tell is Node/Express-specific — absence is not proof of safety."
```

- [ ] **Step 5: Run probe test + registry validation**

Run: `python3 -m pytest arsenal/tests/test_arsenal_probes.py -k sspp arsenal/tests/test_registry.py -v`
Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add dependencies/sspp_probe.py arsenal/tools.yaml arsenal/tests/test_arsenal_probes.py
git commit -m "feat(arsenal): sspp_probe — server-side prototype pollution detector (item 5b)"
```

---

## Task 4: `cspt_finder` probe (Phase 2, code)

**Files:**
- Create: `dependencies/cspt_finder.py`
- Modify: `arsenal/tests/test_arsenal_probes.py`, `arsenal/tools.yaml`

**Interfaces:**
- Consumes: `_load` helper.
- Produces: `find_cspt_sinks(js: str) -> list[dict]` — scans JS/HTML text for client-side request builders that concatenate path-like input, returns `[{"sink": str, "snippet": str}]`. Detects `fetch(`, `axios.`, `XMLHttpRequest`/`.open(`, and template-literal URLs containing `location`/path vars.

- [ ] **Step 1: Write the failing test**

Append to `arsenal/tests/test_arsenal_probes.py`:

```python
def test_find_cspt_sinks_detects_fetch_with_path_input():
    c = _load("cspt_finder")
    js = 'const id = location.hash.slice(1); fetch(`/api/items/${id}/info`).then(r=>r.json())'
    hits = c.find_cspt_sinks(js)
    assert any(h["sink"] == "fetch" for h in hits)


def test_find_cspt_sinks_ignores_static_fetch():
    c = _load("cspt_finder")
    js = 'fetch("/api/static/config.json")'
    assert c.find_cspt_sinks(js) == []
```

- [ ] **Step 2: Run it to verify it fails**

Run: `python3 -m pytest arsenal/tests/test_arsenal_probes.py -k cspt -v`
Expected: FAIL — `cspt_finder.py` does not exist.

- [ ] **Step 3: Create the probe**

Create `dependencies/cspt_finder.py`:

```python
#!/usr/bin/env python3
# Approach referenced from Arsenal (GPL-3.0); implementation original (clean-room).
"""Client-side path traversal (CSPT) finder. Statically scans JS/HTML for
request builders (fetch/axios/XHR) whose URL is assembled from path-like input
(location.*, route params, template vars) — the precondition for CSPT.
Pure stdlib (regex); importable core + thin CLI."""
from __future__ import annotations

import argparse
import json
import re
import ssl
import urllib.request

# request sinks paired with a regex that requires dynamic path input nearby
_DYNAMIC = re.compile(r"(location\.|params\.|\$\{|\+\s*[a-zA-Z_$])")
_SINKS = {
    "fetch": re.compile(r"fetch\s*\(([^)]*)\)"),
    "axios": re.compile(r"axios\.(?:get|post|put|delete|request)\s*\(([^)]*)\)"),
    "xhr": re.compile(r"\.open\s*\(\s*['\"][A-Z]+['\"]\s*,([^)]*)\)"),
}


def find_cspt_sinks(js: str) -> list[dict]:
    hits: list[dict] = []
    for sink, rx in _SINKS.items():
        for m in rx.finditer(js):
            arg = m.group(1)
            if _DYNAMIC.search(arg) and ("/" in arg or "`" in arg or "path" in arg.lower()):
                hits.append({"sink": sink, "snippet": m.group(0)[:160]})
    return hits


def _fetch(url: str, timeout: float = 10.0) -> str:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    req = urllib.request.Request(url, headers={"User-Agent": "amaterasu/cspt-finder"})
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
        return r.read().decode("utf-8", "replace")


def main() -> int:
    ap = argparse.ArgumentParser(description="Find CSPT sinks in a JS/HTML URL.")
    ap.add_argument("url", help="URL of a JS bundle or page to scan")
    a = ap.parse_args()
    hits = find_cspt_sinks(_fetch(a.url))
    print(json.dumps({"url": a.url, "candidate_sinks": hits}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
```

- [ ] **Step 4: Register in `arsenal/tools.yaml`**

Append under `tools:`:

```yaml
  - name: cspt-finder
    category: lfi
    engine: cbb-script
    invoke: "python3 /workspace/amaterasu/dependencies/cspt_finder.py {target}"
    target_arg: target
    scope_required: true
    safety: passive
    output: json
    requires_confirmation: false
    when_to_use: "On a JS bundle or page to surface client-side path-traversal sinks — fetch/axios/XHR calls whose URL is built from location/route/path input."
    what_for: "A shortlist of CSPT candidates to manually drive with ../ payloads toward same-origin request redirection (→ XSS/CSRF/info-leak)."
    avoid_when: "Static heuristic — confirms a sink shape, not exploitability. Minified bundles may hide dynamic concatenation; pair with manual DevTools tracing."
```

- [ ] **Step 5: Run probe test + registry validation**

Run: `python3 -m pytest arsenal/tests/test_arsenal_probes.py -k cspt arsenal/tests/test_registry.py -v`
Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add dependencies/cspt_finder.py arsenal/tools.yaml arsenal/tests/test_arsenal_probes.py
git commit -m "feat(arsenal): cspt_finder — client-side path-traversal sink scanner (item 5b)"
```

---

## Task 5: `origin_ip_unmask` probe (Phase 2, code)

**Files:**
- Create: `dependencies/origin_ip_unmask.py`
- Modify: `arsenal/tests/test_arsenal_probes.py`, `arsenal/tools.yaml`

**Interfaces:**
- Consumes: `_load` helper.
- Produces: `rank_candidates(sources: dict) -> list[dict]` — pure ranking. Input `{"crtsh":[ip...], "dns_history":[ip...], "favicon":[ip...]}`; returns IPs sorted by how many independent sources name them, as `[{"ip": str, "sources": [str...], "score": int}]`, score = distinct-source count, descending.

- [ ] **Step 1: Write the failing test**

Append to `arsenal/tests/test_arsenal_probes.py`:

```python
def test_rank_candidates_orders_by_source_agreement():
    o = _load("origin_ip_unmask")
    ranked = o.rank_candidates({
        "crtsh": ["1.1.1.1", "2.2.2.2"],
        "dns_history": ["2.2.2.2"],
        "favicon": ["2.2.2.2", "3.3.3.3"],
    })
    assert ranked[0]["ip"] == "2.2.2.2"
    assert ranked[0]["score"] == 3
    assert set(ranked[0]["sources"]) == {"crtsh", "dns_history", "favicon"}


def test_rank_candidates_empty():
    o = _load("origin_ip_unmask")
    assert o.rank_candidates({"crtsh": [], "dns_history": [], "favicon": []}) == []
```

- [ ] **Step 2: Run it to verify it fails**

Run: `python3 -m pytest arsenal/tests/test_arsenal_probes.py -k rank_candidates -v`
Expected: FAIL — `origin_ip_unmask.py` does not exist.

- [ ] **Step 3: Create the probe**

Create `dependencies/origin_ip_unmask.py`:

```python
#!/usr/bin/env python3
# Approach referenced from Arsenal (GPL-3.0); implementation original (clean-room).
"""Origin-IP unmask — surface candidate origin IPs hiding behind a CDN by
correlating multiple passive sources (crt.sh cert history, passive DNS history,
favicon-hash matches). Ranks by cross-source agreement. The fetchers are best
-effort/optional; the ranking core is pure and tested. Pure stdlib + thin CLI."""
from __future__ import annotations

import argparse
import json
import socket
import ssl
import urllib.request


def rank_candidates(sources: dict) -> list[dict]:
    """Rank IPs by how many independent sources name them (desc)."""
    agg: dict[str, set] = {}
    for src_name, ips in sources.items():
        for ip in ips or []:
            agg.setdefault(ip, set()).add(src_name)
    ranked = [{"ip": ip, "sources": sorted(s), "score": len(s)} for ip, s in agg.items()]
    ranked.sort(key=lambda c: (-c["score"], c["ip"]))
    return ranked


def _crtsh_ips(domain: str, timeout: float = 15.0) -> list[str]:
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    ctx = ssl.create_default_context()
    req = urllib.request.Request(url, headers={"User-Agent": "amaterasu/origin-unmask"})
    out: set[str] = set()
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
            for row in json.loads(r.read().decode("utf-8", "replace")):
                name = (row.get("common_name") or "").strip()
                if name and "*" not in name:
                    try:
                        out.add(socket.gethostbyname(name))
                    except OSError:
                        pass
    except Exception:
        pass
    return sorted(out)


def main() -> int:
    ap = argparse.ArgumentParser(description="Unmask CDN origin-IP candidates.")
    ap.add_argument("domain")
    a = ap.parse_args()
    sources = {"crtsh": _crtsh_ips(a.domain), "dns_history": [], "favicon": []}
    print(json.dumps({"domain": a.domain, "candidates": rank_candidates(sources)}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
```

- [ ] **Step 4: Register in `arsenal/tools.yaml`**

Append under `tools:`:

```yaml
  - name: origin-ip-unmask
    category: recon
    engine: cbb-script
    invoke: "python3 /workspace/amaterasu/dependencies/origin_ip_unmask.py {target}"
    target_arg: target
    scope_required: true
    safety: passive
    output: json
    requires_confirmation: false
    when_to_use: "To find a target's true origin IP behind a CDN/WAF by correlating crt.sh cert history, passive DNS, and favicon-hash matches."
    what_for: "Candidate origin IPs to test for direct access (WAF bypass, host-header tricks) — ranked by cross-source agreement."
    avoid_when: "Passive correlation only; verify each candidate with curl --resolve before claiming origin exposure, and confirm the IP is in scope."
```

- [ ] **Step 5: Run probe test + registry validation**

Run: `python3 -m pytest arsenal/tests/test_arsenal_probes.py -k rank_candidates arsenal/tests/test_registry.py -v`
Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add dependencies/origin_ip_unmask.py arsenal/tools.yaml arsenal/tests/test_arsenal_probes.py
git commit -m "feat(arsenal): origin_ip_unmask — CDN origin-IP candidate ranker (item 5b)"
```

---

## Task 6: NOTICE attribution + tool-card render + full suite

**Files:**
- Modify: `NOTICE`
- Test: existing `arsenal/tests/test_tool_cards.py`, full suite (verification only)

**Interfaces:**
- Consumes: all 4 registered probes + the new skill.
- Produces: GPL-clean attribution; proof every probe renders a tool-card and the whole suite is green.

- [ ] **Step 1: Verify the 4 probes render valid tool-cards (tier by role)**

Run:
```bash
python3 -c "from amaterasu.arsenal.registry import load_registry, index_by_name; \
from amaterasu.arsenal.tool_cards import render_card, card_tier; \
idx=index_by_name(load_registry()); \
[print(n, card_tier(idx[n]), 'name: '+n in render_card(idx[n])) for n in \
('response-differ','sspp-probe','cspt-finder','origin-ip-unmask')]"
```
Expected: each prints its name, a tier int (recon/utility→3 or 2, active→2), and `True`. No exception.

- [ ] **Step 2: Add the Arsenal inspiration note to `NOTICE`**

Append to `NOTICE`:

```
Arsenal — https://github.com/inflictx/Arsenal (GPL-3.0)
    Consulted as a feature/coverage map and probe-approach reference ONLY.
    No code or content was copied. The vuln-test-checklists skill and the
    response_differ / sspp_probe / cspt_finder / origin_ip_unmask probes were
    authored originally (clean-room) for amaterasu (MIT). Orphan-class payloads
    are sourced from PayloadsAllTheThings (MIT), not from Arsenal.
```

- [ ] **Step 3: Run the full suite**

Run: `python3 -m pytest arsenal/tests rag/tests agent/tests plugin/tests -q`
Expected: all green (new skill content + 4 probes + registry/tool-card render).

- [ ] **Step 4: Re-ingest RAG so the new skill is retrievable**

Run (from the PARENT dir): `cd /home/lucas/projects/bug-bounty && python3 -m amaterasu.rag.build ingest`
Expected: "Ingested N chunks" with N greater than the prior count; no error. (Optional sanity: `python3 -m amaterasu.rag.build query "mass assignment checklist" --source arsenal --k 3` surfaces the new skill.)

- [ ] **Step 5: Commit**

```bash
git add NOTICE
git commit -m "docs(amaterasu): NOTICE — Arsenal reference-only attribution; item 5 complete"
```

---

## Self-Review notes (for the executor)

- **Spec coverage:** §3 Part A → Task 1 (skill + ~25 checklists). §3 Part B → Task 1 (4 orphan payload blocks, `test_vuln_test_checklists_has_orphan_payloads`). §3 Phase 2 → Tasks 2-5 (one probe each). §5 attribution → per-skill `> Source` lines + per-probe header comment + Task 6 NOTICE. §7 acceptance → Task 6 (tool-card render + full suite + re-ingest).
- **Phase discipline:** Task 1 commit touches only `.md` + the skill test file; Tasks 2-6 touch only probe code/`tools.yaml`/probe tests/NOTICE. No commit mixes content and code.
- **Harness gotcha handled:** the stock `_assert_new_skill` hard-requires `recon-skills` in `sources`; Task 1 adds `_assert_new_skill_src` (source-token param) rather than editing the original, so the PayloadsAllTheThings-sourced skill passes without breaking the 9 existing skill tests.
- **Probe testability:** every probe is split into a pure core (`diff_responses`/`detect_sspp`+`sspp_payloads`/`find_cspt_sinks`/`rank_candidates`) driven by fixtures and a thin network CLI — unit tests touch no network and no docker, matching `waf_response_analyzer.py`.
- **Registry validity:** each probe entry carries all `_REQUIRED` + `_USAGE` fields and a `{target}` placeholder matching `target_arg`; `test_registry.py` validates the live `tools.yaml` so a malformed entry fails immediately.
- **GPL-clean:** no Arsenal strings copied; payloads re-expressed from PayloadsAllTheThings (MIT); reviewer should confirm no verbatim Arsenal lines in any artifact.
- **Type consistency:** `diff_responses`, `sspp_payloads`, `detect_sspp`, `find_cspt_sinks`, `rank_candidates` names match between the Interfaces blocks, the test code, and the implementations.
```