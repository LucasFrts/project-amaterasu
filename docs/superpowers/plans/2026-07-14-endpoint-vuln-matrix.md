# Endpoint × vuln-class matrix Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** For each mined/crawled/recon endpoint, deterministically emit hunt leads covering the *set* of vuln-classes its (method, path, params) exposes — each carrying the concrete param — ranked so the highest-value pairs are hunted first inside the existing budget.

**Architecture:** One shared matrix classifier (`agent/endpoint_matrix.py`) generalizes the richer `crawl.classify_endpoint` into a function returning ALL matching `(class, param, tier, rank)` tuples. Both surface builders (`crawl.endpoints_to_surface`, `js_api_miner.catalog_to_surface`) route through it, plus a new fingerprint-endpoint source. Param extraction is added to the JS miner. Everything downstream (Worklist, `rank_surface`, dispatch, skill mapping) is unchanged — the matrix only changes *which surface items exist*. Deterministic code only; no new LLM phase.

**Tech Stack:** Python 3.10, pytest (table-driven). Package rooted at `amaterasu` (import as `amaterasu.agent.*`).

## Global Constraints

- **Deterministic code only** — no new LLM call anywhere in this work. The matrix *proposes* leads; the 3 gates + XSS execution-semantics bar still own promotion.
- **Skill-filtered emission** — a class is emitted ONLY if `personas.skill_dir_for(class)` resolves to a real skill; an unknown class is dropped, never dispatched.
- **Back-compat floor** — an endpoint matching no rule falls back to a single `generic` lead; coverage never regresses below today.
- **Per-endpoint cap** — at most `config.MATRIX_CLASSES_PER_ENDPOINT` (default 3) leads per endpoint, highest-tier first.
- **Fail-open** — every new recon/secret/sourcemap wiring step is wrapped so a fetch/parse error is skipped, never raised.
- **Dedup by construction** — the Worklist key `(url, param, vuln_class)` collapses identical pairs for free; the matrix must not emit exact dupes.
- **Tests run from INSIDE the repo:** `cd amaterasu && python3 -m pytest agent/tests` (conftest roots imports; no PYTHONPATH).
- **Impact tiers:** 1 = highest (hunted first), higher number = lower. `rank_surface` sorts `(impact_tier, -rank_boost)`.

---

## File Structure

| File | Responsibility | Action |
|---|---|---|
| `agent/endpoint_matrix.py` | Shared matrix classifier + `url_to_endpoint` + `is_sensitive` + moved endpoint-shape helpers | **Create** |
| `agent/tests/test_endpoint_matrix.py` | Matrix + helper tests (migrated `classify_*` cases land here) | **Create** |
| `agent/config.py` | `MATRIX_CLASSES_PER_ENDPOINT = 3` | Modify |
| `agent/js_api_miner.py` | `extract_query_params`, `infer_params`, `params` on catalog, route `catalog_to_surface` through matrix, delete `classify_catalog_entry` | Modify |
| `agent/crawl.py` | Route `endpoints_to_surface` through matrix, delete `classify_endpoint` + moved helpers | Modify |
| `agent/tests/test_js_api_miner.py` | Param-extraction + catalog-surface integration tests | Modify |
| `agent/tests/test_crawl_surface.py` | Re-point to matrix-produced surface | Modify |
| `agent/memory/intel_ingest.py` | `secret_records(host, secrets)` | Modify |
| `agent/orchestrator.py` | Fingerprint→surface + sourcemap mining + secrets→memory (after `set_fingerprint`); suspected∪seeded worklist union; intel-dead-data removal | Modify |
| `agent/blackboard.py` | Remove `Apex.add_intel` + `state["intel"]` | Modify |
| `agent/mcp/amaterasu-mcp.json` | Drop `caido` from registry | Modify |

---

## Task 1: Shared matrix module (`endpoint_matrix.py`)

**Files:**
- Create: `agent/endpoint_matrix.py`
- Create: `agent/tests/test_endpoint_matrix.py`
- Modify: `agent/config.py` (add `MATRIX_CLASSES_PER_ENDPOINT`)

**Interfaces:**
- Consumes: `config.MATRIX_CLASSES_PER_ENDPOINT`, `personas.skill_dir_for`.
- Produces:
  - `endpoint_vuln_classes(ep: dict) -> list[tuple[str, str, int, int]]` — `[(vuln_class, param, impact_tier, rank_boost)]`, skill-filtered, deduped, capped, sorted best-first. `ep` = `{method, path, params, sensitive?, resource?}`. Never empty (generic floor).
  - `url_to_endpoint(url: str, method: str = "GET") -> dict` — `{method, path, params, url}` (params from the query string).
  - `is_sensitive(path: str) -> bool`.

- [ ] **Step 1: Add the config constant**

Add to `agent/config.py` right after `SPECIALIZED_PER_HOST = 3` (line 52):

```python
MATRIX_CLASSES_PER_ENDPOINT = 3   # max leads emitted per endpoint by endpoint_matrix
                                  # (highest-tier first) so one endpoint can't
                                  # monopolize the surface budget (25).
```

- [ ] **Step 2: Write the failing test file**

Create `agent/tests/test_endpoint_matrix.py`:

```python
from amaterasu.agent.endpoint_matrix import (
    endpoint_vuln_classes, url_to_endpoint, is_sensitive,
)


def _classes(ep):
    return {(c, p) for (c, p, _t, _r) in endpoint_vuln_classes(ep)}


def test_search_query_param_emits_xss_and_sqli_on_that_param():
    ep = {"method": "GET", "path": "/rest/products/search", "params": ["q"]}
    got = _classes(ep)
    assert ("xss", "q") in got
    assert ("sqli", "q") in got


def test_id_get_emits_idor():
    ep = {"method": "GET", "path": "/api/users/{id}", "params": []}
    assert ("idor", "") in _classes(ep)


def test_post_money_endpoint_emits_business_logic_and_body_injection():
    ep = {"method": "POST", "path": "/api/wallet/withdraw", "params": [], "sensitive": True}
    got = _classes(ep)
    assert ("business-logic", "") in got
    assert ("csrf", "") in got
    assert ("sqli", "body") in got or ("nosqli", "body") in got


def test_redirect_param_emits_ssrf_and_open_redirect():
    ep = {"method": "GET", "path": "/go", "params": ["redirect"]}
    got = _classes(ep)
    assert ("ssrf", "redirect") in got
    assert ("open-redirect", "redirect") in got


def test_file_param_emits_lfi_and_ssti():
    ep = {"method": "GET", "path": "/render", "params": ["template"]}
    got = _classes(ep)
    assert ("lfi", "template") in got
    assert ("ssti", "template") in got


def test_login_path_emits_auth_bypass_and_sqli():
    ep = {"method": "POST", "path": "/rest/user/login", "params": []}
    got = _classes(ep)
    assert ("auth-bypass", "") in got
    assert ("sqli", "") in got


def test_paramless_generic_falls_back_to_one_generic_lead():
    ep = {"method": "GET", "path": "/api/ping", "params": []}
    assert endpoint_vuln_classes(ep) == [("generic", "", 3, 0)]


def test_unknown_class_never_emitted():
    # every emitted class must resolve to a real skill
    from amaterasu.agent.personas import skill_dir_for
    ep = {"method": "POST", "path": "/rest/products/search", "params": ["q"], "sensitive": True}
    for cls, _p, _t, _r in endpoint_vuln_classes(ep):
        assert cls == "generic" or skill_dir_for(cls), cls


def test_per_endpoint_cap_keeps_highest_tier():
    # a rich endpoint that matches many classes yields at most the cap, tier-1 kept
    from amaterasu.agent.config import MATRIX_CLASSES_PER_ENDPOINT
    ep = {"method": "POST", "path": "/rest/user/login",
          "params": ["q", "redirect", "template"], "sensitive": True}
    got = endpoint_vuln_classes(ep)
    assert len(got) <= MATRIX_CLASSES_PER_ENDPOINT
    assert min(t for (_c, _p, t, _r) in got) == 1   # a tier-1 lead survived the cap


def test_static_asset_is_generic_only():
    ep = {"method": "GET", "path": "/main.js", "params": [], "resource": "script"}
    assert endpoint_vuln_classes(ep) == [("generic", "", 4, 0)]


def test_url_to_endpoint_extracts_query_params():
    ep = url_to_endpoint("https://x.test/rest/products/search?q=1&limit=5")
    assert ep["path"] == "/rest/products/search"
    assert set(ep["params"]) == {"q", "limit"}
    assert ep["method"] == "GET"


def test_is_sensitive():
    assert is_sensitive("/api/payout/confirm")
    assert not is_sensitive("/api/ping")
```

- [ ] **Step 3: Run the test to verify it fails**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_endpoint_matrix.py -q`
Expected: FAIL — `ModuleNotFoundError: No module named 'amaterasu.agent.endpoint_matrix'`.

- [ ] **Step 4: Write the module**

Create `agent/endpoint_matrix.py`:

```python
"""Shared endpoint → vuln-class matrix (design 2026-07-14).

Generalizes the old single-class `crawl.classify_endpoint` into ONE function that
returns the FULL set of (vuln_class, param, impact_tier, rank_boost) an endpoint's
(method, path, params) exposes. Both surface builders (crawl + js-catalog) and the
fingerprint-endpoint source route through it, so coverage is systematic instead of
one-class-per-endpoint. Deterministic + pure — the rules are DATA, so adding a class
is a one-line edit, not control-flow. Only classes that resolve to a real skill are
emitted; unknowns are dropped, never dispatched.
"""
from __future__ import annotations

import re
from urllib.parse import parse_qs, urlparse

from amaterasu.agent.config import MATRIX_CLASSES_PER_ENDPOINT
from amaterasu.agent.personas import skill_dir_for

_STATE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
_STATIC_EXT = (".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
               ".woff", ".woff2", ".ttf", ".map", ".mp4", ".webp", ".avif")
_AUTH_TOKENS = ("login", "logout", "auth", "oauth", "sso", "saml", "token",
                "session", "password", "passwd", "reset", "mfa", "otp", "2fa")
_REDIRECT_PARAMS = {"redirect", "redirect_uri", "redirecturl", "url", "uri", "next",
                    "return", "returnurl", "callback", "continue", "dest",
                    "destination", "goto"}
_REFLECT_PARAMS = {"q", "query", "search", "term", "keyword", "s", "name",
                   "message", "comment", "title", "text"}
_FILE_PARAMS = {"file", "path", "doc", "template", "page", "include", "filename", "dir"}

_SENSITIVE = re.compile(
    r"age-verif|email|phone|kyc|document|payout|billing|card|balance|wallet|"
    r"payment|address|password|2fa|token|session|verif|private|messag|"
    r"conversation|transaction|order|withdraw|admin|role|permission|impersonat|"
    r"refund|invoice|ssn|tax|bank|payin", re.I)


def is_sensitive(path: str) -> bool:
    """True if the path looks security-relevant (PII / money / auth / messaging)."""
    return bool(_SENSITIVE.search(path or ""))


def _is_id_param(name: str) -> bool:
    n = (name or "").lower()
    return (n == "id" or n.endswith("_id") or n.endswith("id")
            or n in ("uid", "uuid", "ref", "oid", "pid", "gid", "account",
                     "order", "invoice", "file", "doc", "object", "key"))


def _is_static(lpath: str, resource: str) -> bool:
    return (lpath.endswith(_STATIC_EXT)
            or (resource or "").lower() in ("script", "stylesheet", "image", "font", "media"))


def url_to_endpoint(url: str, method: str = "GET") -> dict:
    """Full/relative URL string -> normalized endpoint {method, path, params, url}.
    Query keys become params so the matrix can attack them (recon/gau/katana URLs)."""
    pr = urlparse(url or "")
    return {"method": (method or "GET").upper(), "path": pr.path or "/",
            "params": sorted(parse_qs(pr.query).keys()), "url": url}


def _norm(ep: dict) -> dict:
    path = ep.get("path") or ""
    return {"path": path, "lpath": path.lower(),
            "method": (ep.get("method") or "GET").upper(),
            "params": [str(p) for p in (ep.get("params") or []) if str(p)],
            "sensitive": bool(ep.get("sensitive")) or is_sensitive(path),
            "resource": ep.get("resource") or ""}


def _raw_classes(ep: dict) -> list[tuple[str, str, int, int]]:
    """All (class, param, tier, rank) an endpoint exposes — before skill-filter/cap."""
    n = _norm(ep)
    if _is_static(n["lpath"], n["resource"]):
        return [("generic", "", 4, 0)]
    out: list[tuple[str, str, int, int]] = []
    state = n["method"] in _STATE_METHODS
    sens = n["sensitive"]
    lpath = n["lpath"]

    for p in n["params"]:                        # per-param (injection) rules
        lp = p.lower()
        if lp in _FILE_PARAMS:
            out += [("lfi", p, 2, 2), ("ssti", p, 2, 2)]
        if lp in _REDIRECT_PARAMS:
            out += [("ssrf", p, 2, 2), ("open-redirect", p, 2, 1)]
        if _is_id_param(p):
            out += [("idor", p, 2, 2)]
        inj_tier = 1 if (sens or lp in _REFLECT_PARAMS) else 2   # design §3
        out += [("xss", p, inj_tier, 1), ("sqli", p, inj_tier, 1)]

    if state:                                    # body-accepting (POST/PUT/PATCH/DELETE)
        out += [("sqli", "body", 2, 1), ("nosqli", "body", 2, 1), ("csrf", "", 2, 1)]
    if "{id}" in lpath:                          # id in path
        out += [("idor", "", 2, 2)]
    if state and sens:                           # money/PII mutation
        out += [("business-logic", "", 1, 3)]
    if any(tok in lpath for tok in _AUTH_TOKENS):   # auth surface
        out += [("auth-bypass", "", 1, 3), ("sqli", "", 1, 2)]
    if lpath.endswith(".xml") or "xml" in n["resource"].lower():
        out += [("xxe", "body", 2, 1)]
    return out


def endpoint_vuln_classes(ep: dict) -> list[tuple[str, str, int, int]]:
    """The capped, skill-filtered, deduped, best-first list of (class, param, tier,
    rank) for one endpoint. Never empty — an endpoint matching no rule (or only
    unknown classes) falls back to a single generic lead (back-compat)."""
    best: dict[tuple[str, str], tuple[str, str, int, int]] = {}
    for cls, param, tier, rank in _raw_classes(ep):
        if cls != "generic" and not skill_dir_for(cls):
            continue
        k = (cls, param)
        cur = best.get(k)
        if cur is None or (tier, -rank) < (cur[2], -cur[3]):
            best[k] = (cls, param, tier, rank)
    items = sorted(best.values(), key=lambda t: (t[2], -t[3], t[0], t[1]))
    if not items:
        return [("generic", "", 3, 0)]   # back-compat floor: no rule matched
    return items[:MATRIX_CLASSES_PER_ENDPOINT]
```

- [ ] **Step 5: Run the test to verify it passes**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_endpoint_matrix.py -q`
Expected: PASS (12 passed).

- [ ] **Step 6: Commit**

```bash
git add agent/endpoint_matrix.py agent/tests/test_endpoint_matrix.py agent/config.py
git commit -m "feat(matrix): shared endpoint→vuln-class matrix classifier

Multi-class, param-aware, skill-filtered, capped. Deterministic rule table."
```

---

## Task 2: Param extraction in the JS miner

**Files:**
- Modify: `agent/js_api_miner.py`
- Modify: `agent/tests/test_js_api_miner.py`

**Interfaces:**
- Consumes: `normalize_path` (existing), `is_sensitive` from `endpoint_matrix`.
- Produces:
  - `extract_query_params(js_text: str) -> dict[str, list[str]]` — normalized-path → ordered unique param names.
  - `infer_params(method: str, path: str) -> list[str]` — fallback params.
  - `build_catalog` entries now carry `params: list[str]`.

- [ ] **Step 1: Write the failing tests**

Append to `agent/tests/test_js_api_miner.py`:

```python
from amaterasu.agent.js_api_miner import (
    extract_query_params, infer_params, build_catalog,
)


def test_extract_query_params_single():
    js = 'this.http.get(base+"/rest/products/search?q=")'
    assert extract_query_params(js).get("/rest/products/search") == ["q"]


def test_extract_query_params_multiple():
    js = 'client.get("/api/list?a=1&b=2")'
    assert extract_query_params(js).get("/api/list") == ["a", "b"]


def test_extract_query_params_template_literal_key_dropped():
    # a `${x}` VALUE is fine; only real static keys are captured
    js = 'e.get(`/x?limit=${n}&sort=asc`)'
    got = extract_query_params(js).get("/x")
    assert got == ["limit", "sort"]


def test_extract_query_params_none():
    assert extract_query_params('e.get("/x")') == {}


def test_infer_params_id_path():
    assert infer_params("GET", "/users/{id}") == ["id"]


def test_infer_params_search_path():
    assert infer_params("GET", "/products/search") == ["q"]


def test_infer_params_post_body():
    assert infer_params("POST", "/feedback") == ["body"]


def test_build_catalog_attaches_params():
    js = 'e.get(base+"/rest/products/search?q=") ; e.post("/api/Feedbacks")'
    cat = {e["path"]: e for e in build_catalog([js])}
    assert cat["/rest/products/search"]["params"] == ["q"]
    assert cat["/api/Feedbacks"]["params"] == ["body"]   # POST fallback
```

- [ ] **Step 2: Run to verify failure**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_js_api_miner.py -q -k "extract_query or infer_params or attaches_params"`
Expected: FAIL — `ImportError: cannot import name 'extract_query_params'`.

- [ ] **Step 3: Add the extraction functions + wire into build_catalog**

In `agent/js_api_miner.py`, add after `_VERB_CALL` (line 35) a query-capturing regex:

```python
#   .verb(base+"/path?a=&b=") — capture the query string so params survive
_VERB_QUERY = re.compile(
    r"""\.(?:get|post|put|delete|patch)\([^)]*?['"`](?P<path>/[^'"`?]+)\?(?P<qs>[^'"`]+)['"`]""")

_SEARCH_HINT = ("search", "find", "query", "lookup", "list", "filter")
_STATE_VERBS = {"POST", "PUT", "PATCH"}
_QKEY = re.compile(r"^[A-Za-z_][A-Za-z0-9_\-]*$")
```

Add the two functions after `mine_endpoints` (line 77):

```python
def _param_names(qs: str) -> list[str]:
    """Static param keys from a query string, dropping `${…}`/`{…}` template noise."""
    names: list[str] = []
    for kv in re.split(r"[&;]", qs or ""):
        key = kv.split("=", 1)[0]
        key = re.sub(r"\$\{[^}]*\}|\{[^}]*\}", "", key).strip()
        if key and _QKEY.match(key) and key not in names:
            names.append(key)
    return names


def extract_query_params(js_text: str) -> dict[str, list[str]]:
    """Normalized-path -> ordered unique query keys the SPA appends at call-sites."""
    out: dict[str, list[str]] = {}
    for m in _VERB_QUERY.finditer(js_text or ""):
        path = normalize_path(m.group("path"))
        bucket = out.setdefault(path, [])
        for p in _param_names(m.group("qs")):
            if p not in bucket:
                bucket.append(p)
    return out


def infer_params(method: str, path: str) -> list[str]:
    """Fallback params when no literal query is visible: `{id}` path -> id; a
    search/list path -> the conventional `q`; a POST/PUT/PATCH -> a `body` sentinel
    so body-injection classes still get a lead."""
    lp = (path or "").lower()
    params: list[str] = []
    if "{id}" in lp:
        params.append("id")
    if any(h in lp for h in _SEARCH_HINT):
        params.append("q")
    if not params and (method or "GET").upper() in _STATE_VERBS:
        params.append("body")
    return params
```

Replace the `is_sensitive` function (lines 103-106) with an import — delete the local
definition and its `_SENSITIVE` regex (lines 46-52, 103-106) and add at the top import block:

```python
from amaterasu.agent.endpoint_matrix import is_sensitive
```

Rewrite `build_catalog` (lines 109-118) to aggregate params and attach them:

```python
def build_catalog(js_texts: Iterable[str]) -> list[dict]:
    """Aggregate endpoint templates across bundles into a sorted, deduped catalog:
    `[{method, path, sensitive, params}]`, ordered by path then method. `params` are
    the literal query keys seen at call-sites, or an inferred fallback."""
    texts = list(js_texts)
    eps: set[tuple[str, str]] = set()
    qparams: dict[str, list[str]] = {}
    for txt in texts:
        eps |= mine_endpoints(txt)
        for path, ps in extract_query_params(txt).items():
            bucket = qparams.setdefault(path, [])
            for p in ps:
                if p not in bucket:
                    bucket.append(p)
    out = []
    for path, meth in sorted((p, m) for (m, p) in eps):
        params = qparams.get(path) or infer_params(meth, path)
        out.append({"method": meth, "path": path,
                    "sensitive": is_sensitive(path), "params": params})
    return out
```

> **Note:** `is_sensitive` moved to `endpoint_matrix`. If any other module imports
> `js_api_miner.is_sensitive`, the re-export above keeps it working (the name is now
> bound in `js_api_miner`'s namespace via the import).

- [ ] **Step 4: Run to verify pass**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_js_api_miner.py -q`
Expected: PASS (existing miner tests + 8 new).

- [ ] **Step 5: Commit**

```bash
git add agent/js_api_miner.py agent/tests/test_js_api_miner.py
git commit -m "feat(js-miner): extract query params + attach to catalog entries

extract_query_params + infer_params fallback; is_sensitive moves to endpoint_matrix."
```

---

## Task 3: Route `catalog_to_surface` through the matrix

**Files:**
- Modify: `agent/js_api_miner.py` (delete `classify_catalog_entry`, rewrite `catalog_to_surface`)
- Modify: `agent/tests/test_js_api_miner.py`

**Interfaces:**
- Consumes: `endpoint_matrix.endpoint_vuln_classes`.
- Produces: `catalog_to_surface(catalog, host, *, base_url=None) -> list[dict]` — one surface item per `(class, param)` tuple, `case="js-catalog"`, `source="js_api_miner"`, carrying `impact_tier`/`rank_boost`.

- [ ] **Step 1: Write the failing integration test**

Append to `agent/tests/test_js_api_miner.py`:

```python
from amaterasu.agent.js_api_miner import catalog_to_surface


def test_catalog_to_surface_emits_xss_and_sqli_on_search_param():
    catalog = [{"method": "GET", "path": "/rest/products/search",
                "sensitive": False, "params": ["q"]}]
    surf = catalog_to_surface(catalog, "juice.test", base_url="http://localhost:3000")
    keys = {(s["url"], s["param"], s["vuln_class"]) for s in surf}
    url = "http://localhost:3000/rest/products/search"
    assert (url, "q", "xss") in keys
    assert (url, "q", "sqli") in keys
    assert all(s["case"] == "js-catalog" and s["source"] == "js_api_miner" for s in surf)


def test_catalog_to_surface_paramless_generic_still_seeds_one_lead():
    catalog = [{"method": "GET", "path": "/api/ping", "sensitive": False, "params": []}]
    surf = catalog_to_surface(catalog, "x.test")
    assert len(surf) == 1
    assert surf[0]["vuln_class"] == "generic"
```

- [ ] **Step 2: Run to verify failure**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_js_api_miner.py -q -k catalog_to_surface`
Expected: FAIL — current `catalog_to_surface` emits one `param=""` item, so `("…","q","xss")` is absent.

- [ ] **Step 3: Delete `classify_catalog_entry`, rewrite `catalog_to_surface`**

In `agent/js_api_miner.py` delete `_STATE` (line 156) and `classify_catalog_entry` (lines 159-177). Add to the import block:

```python
from amaterasu.agent.endpoint_matrix import endpoint_vuln_classes
```

Replace `catalog_to_surface` (lines 180-197) with:

```python
def catalog_to_surface(catalog: list[dict], host: str, *, base_url: str | None = None) -> list[dict]:
    """Convert a mined catalog into ranked hunt surface items via the shared matrix.
    One item per (vuln_class, param) the endpoint exposes (capped per endpoint), so an
    endpoint's full vuln-class SET is hunted, not one class. The `{id}` template stays
    in the url (the hunter resolves it). URLs build against `base_url` (a full
    scheme://host[:port]); when omitted, `host` yields the internet default https://."""
    base = _as_base(base_url or host)
    out: list[dict] = []
    for e in catalog or []:
        path = e.get("path") or ""
        url = urljoin(base + "/", path.lstrip("/"))
        method = (e.get("method") or "GET").upper()
        ep = {"method": method, "path": path, "params": e.get("params") or [],
              "sensitive": e.get("sensitive"), "resource": path}
        for cls, param, tier, rank in endpoint_vuln_classes(ep):
            out.append({"url": url, "host": host, "param": param,
                        "vuln_class": cls, "impact_tier": tier, "rank_boost": rank,
                        "method": method, "resource": path,
                        "case": "js-catalog", "source": "js_api_miner"})
    print(f"js-catalog matrix: {len(catalog or [])} endpoints -> {len(out)} leads")
    return out
```

- [ ] **Step 4: Run to verify pass**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_js_api_miner.py -q`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add agent/js_api_miner.py agent/tests/test_js_api_miner.py
git commit -m "feat(js-miner): route catalog_to_surface through shared matrix

Delete single-class classify_catalog_entry; emit the full vuln-class set per endpoint."
```

---

## Task 4: Route `crawl.endpoints_to_surface` through the matrix

**Files:**
- Modify: `agent/crawl.py` (delete `classify_endpoint` + moved helpers, rewrite `endpoints_to_surface`)
- Modify: `agent/tests/test_crawl_surface.py`

**Interfaces:**
- Consumes: `endpoint_matrix.endpoint_vuln_classes`.
- Produces: `endpoints_to_surface(endpoints, host) -> list[dict]` — one item per `(class, param)` (capped), `case="authed-endpoint"`, `source="crawl"`.

- [ ] **Step 1: Update the surface test to expect multi-class**

Open `agent/tests/test_crawl_surface.py`. Replace any assertion that a search/param
endpoint yields a single `xss` item with the multi-class expectation. Add:

```python
from amaterasu.agent.crawl import endpoints_to_surface


def test_endpoints_to_surface_search_param_emits_xss_and_sqli():
    eps = [{"url": "https://h.test/search?q=x", "path": "/search",
            "method": "GET", "params": ["q"], "resource": "document"}]
    surf = endpoints_to_surface(eps, "h.test")
    got = {(s["param"], s["vuln_class"]) for s in surf}
    assert ("q", "xss") in got
    assert ("q", "sqli") in got
    assert all(s["case"] == "authed-endpoint" and s["source"] == "crawl" for s in surf)
```

- [ ] **Step 2: Run to verify failure**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_crawl_surface.py -q`
Expected: FAIL — old classifier emits only `("q","xss")`, no `sqli`.

- [ ] **Step 3: Delete `classify_endpoint` + moved helpers, rewrite `endpoints_to_surface`**

In `agent/crawl.py` delete the block lines 401-452: the constants `_STATIC_EXT`,
`_STATE_METHODS`, `_AUTH_TOKENS`, `_REDIRECT_PARAMS`, `_REFLECT_PARAMS`, and the
functions `_is_id_param`, `_is_static`, `classify_endpoint`.

> **Check first:** `grep -n "_is_static\|_is_id_param\|_STATE_METHODS\|_AUTH_TOKENS\|_REDIRECT_PARAMS\|_REFLECT_PARAMS\|classify_endpoint" agent/crawl.py`
> — if any of these names is referenced elsewhere in `crawl.py` (outside the deleted
> block), re-point that reference to `endpoint_matrix` (which now owns the canonical
> copies) instead of deleting blindly.

Add to the `crawl.py` import block:

```python
from amaterasu.agent.endpoint_matrix import endpoint_vuln_classes
```

Replace `endpoints_to_surface` (lines 455-471) with:

```python
def endpoints_to_surface(endpoints: list[dict], host: str) -> list[dict]:
    """Convert harvested Endpoints into ranked hunt surface via the shared matrix.
    One item per (vuln_class, param) the endpoint exposes (capped per endpoint), so
    the authenticated surface is hunted across its full vuln-class set, not one class."""
    out: list[dict] = []
    for ep in endpoints or []:
        method = ep.get("method", "GET")
        for cls, param, tier, rank in endpoint_vuln_classes(ep):
            out.append({
                "url": ep.get("url", ""), "host": host, "param": param,
                "vuln_class": cls, "impact_tier": tier, "rank_boost": rank,
                "method": method, "resource": ep.get("resource", ""),
                "case": "authed-endpoint", "source": "crawl"})
    return out
```

- [ ] **Step 4: Run the crawl test suite**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_crawl_surface.py agent/tests/test_crawl.py -q`
Expected: PASS. If `test_crawl.py` had `classify_endpoint` unit cases, they are now
covered by `test_endpoint_matrix.py` — delete the now-dead `classify_endpoint` cases
from `test_crawl.py` (they import a deleted symbol).

- [ ] **Step 5: Commit**

```bash
git add agent/crawl.py agent/tests/test_crawl_surface.py agent/tests/test_crawl.py
git commit -m "feat(crawl): route endpoints_to_surface through shared matrix

Delete single-class classify_endpoint + moved helpers; unify on endpoint_matrix."
```

---

## Task 5: Fingerprint endpoints → recon-endpoint surface

**Files:**
- Modify: `agent/orchestrator.py` (post-`set_fingerprint` block)
- Modify: `agent/tests/test_orchestrator.py`

**Interfaces:**
- Consumes: `endpoint_matrix.url_to_endpoint`, `endpoint_matrix.endpoint_vuln_classes`, `Subdomain.add_surface`.
- Produces: surface items `case="recon-endpoint"`, `source="fingerprint"`, deduped against crawl/js-catalog by the Worklist key (via `add_surface`).

- [ ] **Step 1: Write the failing helper test**

Add a new test file `agent/tests/test_recon_endpoint_surface.py`:

```python
from amaterasu.agent.orchestrator import _fingerprint_endpoint_surface


def test_fingerprint_endpoints_routed_through_matrix():
    fp = {"js": {"endpoints": ["https://h.test/rest/products/search?q=1",
                               "https://h.test/admin"], "sourcemaps": [], "secrets": []}}
    surf = _fingerprint_endpoint_surface(fp, "h.test")
    got = {(s["param"], s["vuln_class"]) for s in surf}
    assert ("q", "xss") in got and ("q", "sqli") in got     # search?q=
    assert ("", "auth-bypass") in got                        # /admin path token
    assert all(s["case"] == "recon-endpoint" and s["source"] == "fingerprint" for s in surf)


def test_fingerprint_endpoint_surface_empty_when_no_endpoints():
    assert _fingerprint_endpoint_surface({"js": {"endpoints": []}}, "h.test") == []
```

- [ ] **Step 2: Run to verify failure**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_recon_endpoint_surface.py -q`
Expected: FAIL — `ImportError: cannot import name '_fingerprint_endpoint_surface'`.

- [ ] **Step 3: Add the helper + wire it after `set_fingerprint`**

In `agent/orchestrator.py`, add the import near the other `agent` imports (top of file):

```python
from amaterasu.agent.endpoint_matrix import endpoint_vuln_classes, url_to_endpoint
```

Add the helper (place it near the other `_*_seed_surface` helpers, ~line 1720):

```python
def _fingerprint_endpoint_surface(fp: dict, host: str) -> list[dict]:
    """Turn a host's fingerprint.js.endpoints (katana/ffuf/gau in-scope URLs) into
    ranked, class-tagged hunt surface through the shared matrix — the third surface
    source. Deduped against crawl/js-catalog by the Worklist key at add_surface."""
    out: list[dict] = []
    for u in (fp.get("js", {}) or {}).get("endpoints", []) or []:
        try:
            ep = url_to_endpoint(u)
            for cls, param, tier, rank in endpoint_vuln_classes(ep):
                out.append({"url": u, "host": host, "param": param,
                            "vuln_class": cls, "impact_tier": tier, "rank_boost": rank,
                            "method": "GET", "resource": ep.get("path", ""),
                            "case": "recon-endpoint", "source": "fingerprint"})
        except Exception:
            continue   # fail-open per endpoint
    return out
```

Wire it into the fingerprint loop. In the block at line 643-648, after `sd.set_fingerprint(fp)` and before `apex.save()`, insert:

```python
                        recon_surf = _fingerprint_endpoint_surface(fp, host)
                        if recon_surf:
                            sd.add_surface(recon_surf)
```

- [ ] **Step 4: Run to verify pass**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_recon_endpoint_surface.py -q`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add agent/orchestrator.py agent/tests/test_recon_endpoint_surface.py
git commit -m "feat(recon): fingerprint endpoints -> ranked hunt surface via matrix

katana/ffuf/gau URLs become class-tagged leads (case=recon-endpoint), deduped."
```

---

## Task 6: Secrets → RunMemory intel (+ credential-like secret → surface)

**Files:**
- Modify: `agent/memory/intel_ingest.py` (`secret_records`)
- Modify: `agent/orchestrator.py` (post-`set_fingerprint` secret drain)
- Modify: `agent/tests/test_memory_intel_ingest.py`
- Modify: `agent/tests/test_recon_endpoint_surface.py`

**Interfaces:**
- Consumes: `MemoryRecord`, `memory_writer.store.add`.
- Produces:
  - `secret_records(host: str, secrets: list[dict]) -> list[MemoryRecord]` — one `kind="secret"` record per leaklens hit.
  - `_credential_surface(secrets, host) -> list[dict]` — surface leads for endpoint-like secrets.

- [ ] **Step 1: Write the failing tests**

Append to `agent/tests/test_memory_intel_ingest.py`:

```python
from amaterasu.agent.memory.intel_ingest import secret_records


def test_secret_records_tags_kind_secret():
    secs = [{"rule": "aws-key", "url": "https://h.test/main.js", "validation": ""}]
    recs = secret_records("h.test", secs)
    assert len(recs) == 1
    assert recs[0].kind == "secret"
    assert recs[0].host == "h.test"
    assert "aws-key" in recs[0].claim


def test_secret_records_skips_non_dict():
    assert secret_records("h.test", ["oops", None]) == []
```

Append to `agent/tests/test_recon_endpoint_surface.py`:

```python
from amaterasu.agent.orchestrator import _credential_surface


def test_credential_like_secret_seeds_a_surface_lead():
    secs = [{"rule": "internal-api-base", "url": "https://h.test/config.js",
             "value": "https://internal-api.h.test/v1"}]
    surf = _credential_surface(secs, "h.test")
    assert any(s["source"] == "fingerprint-secret" for s in surf)
```

- [ ] **Step 2: Run to verify failure**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_memory_intel_ingest.py agent/tests/test_recon_endpoint_surface.py -q -k "secret or credential"`
Expected: FAIL — `secret_records` / `_credential_surface` not defined.

- [ ] **Step 3: Add `secret_records`**

Append to `agent/memory/intel_ingest.py`:

```python
def secret_records(host: str, secrets: list[dict]) -> list[MemoryRecord]:
    """leaklens/crawl secret hits -> `secret`-tagged intel records so the
    retrieval-first hunter recalls 'this host leaked an API key/token/URL' when it
    orients a lead. Same MemoryWriter path as analyst intel — no new channel."""
    out = []
    for s in secrets or []:
        if not isinstance(s, dict):
            continue
        rule = s.get("rule") or "secret"
        out.append(MemoryRecord(
            host=host or "", vuln_class="", kind="secret",
            claim=f"leaked {rule}",
            text=json.dumps(s, default=str, sort_keys=True)[:800], ts=""))
    return out
```

- [ ] **Step 4: Add `_credential_surface` + wire the secret drain**

In `agent/orchestrator.py` add the helper near `_fingerprint_endpoint_surface`:

```python
_CRED_ENDPOINT_HINT = ("api", "endpoint", "base", "url", "uri", "host", "graphql")


def _credential_surface(secrets: list[dict], host: str) -> list[dict]:
    """A secret that is itself an endpoint (an internal API base) also seeds ONE
    generic surface lead so the hunter probes it. Value must look like an http(s) URL."""
    import re as _re
    out: list[dict] = []
    for s in secrets or []:
        if not isinstance(s, dict):
            continue
        rule = str(s.get("rule", "")).lower()
        val = str(s.get("value", "") or s.get("match", ""))
        m = _re.search(r"https?://[^\s\"']+", val)
        if m and any(h in rule for h in _CRED_ENDPOINT_HINT):
            out.append({"url": m.group(0), "host": host, "param": "",
                        "vuln_class": "generic", "impact_tier": 2, "rank_boost": 1,
                        "method": "GET", "resource": "", "case": "recon-endpoint",
                        "source": "fingerprint-secret"})
    return out
```

Extend the post-`set_fingerprint` block (from Task 5) so secrets drain to memory and
credential-like secrets seed surface. `memory_writer` is in scope in `run()` (bound at
line 546). After the `recon_surf` insert add:

```python
                        secs = (fp.get("js", {}) or {}).get("secrets", []) or []
                        if secs:
                            if memory_writer is not None:
                                try:
                                    from amaterasu.agent.memory.intel_ingest import secret_records
                                    memory_writer.store.add(secret_records(host, secs))
                                except Exception:
                                    pass
                            cred_surf = _credential_surface(secs, host)
                            if cred_surf:
                                sd.add_surface(cred_surf)
```

- [ ] **Step 5: Run to verify pass**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_memory_intel_ingest.py agent/tests/test_recon_endpoint_surface.py -q`
Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add agent/memory/intel_ingest.py agent/orchestrator.py \
        agent/tests/test_memory_intel_ingest.py agent/tests/test_recon_endpoint_surface.py
git commit -m "feat(recon): drain fingerprint secrets to RunMemory + seed endpoint secrets

secret_records (kind=secret) + credential-like secret -> surface lead. Fail-open."
```

---

## Task 7: Sourcemaps → more endpoints (dead-data → source)

**Files:**
- Modify: `agent/orchestrator.py` (sourcemap mining in the fingerprint block)
- Modify: `agent/tests/test_recon_endpoint_surface.py`

**Interfaces:**
- Consumes: `js_api_miner.mine_bundles`, `js_api_miner.catalog_to_surface`, `js_api_miner._proxy_get`/`_direct_get`.
- Produces: `_sourcemap_surface(maps, host, base_url, fetch_fn) -> list[dict]` — endpoints mined from `.map` bodies, `source="sourcemap"`, deduped against the bundle catalog by the Worklist key.

- [ ] **Step 1: Write the failing test (injected fetch, no network)**

Append to `agent/tests/test_recon_endpoint_surface.py`:

```python
from amaterasu.agent.orchestrator import _sourcemap_surface


def test_sourcemap_mining_yields_endpoints():
    body = 'foo.get(base+"/rest/adminonly")'   # a path the minified bundle hid
    surf = _sourcemap_surface(["https://h.test/main.js.map"], "h.test",
                              base_url="https://h.test", fetch_fn=lambda u: body)
    paths = {s["resource"] for s in surf}
    assert "/rest/adminonly" in paths
    assert all(s["source"] == "sourcemap" for s in surf)


def test_sourcemap_mining_failopen():
    def boom(u):
        raise RuntimeError("no fetch")
    assert _sourcemap_surface(["https://h.test/x.map"], "h.test",
                              base_url="https://h.test", fetch_fn=boom) == []
```

- [ ] **Step 2: Run to verify failure**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_recon_endpoint_surface.py -q -k sourcemap`
Expected: FAIL — `_sourcemap_surface` not defined.

- [ ] **Step 3: Add `_sourcemap_surface` + wire it**

Add the helper near the other recon helpers in `agent/orchestrator.py`:

```python
def _sourcemap_surface(maps, host, *, base_url, fetch_fn) -> list[dict]:
    """Mine in-scope `.map` bodies with the js miner (a source map inlines the
    un-minified source, whose call-sites `mine_endpoints` parses) -> ranked surface
    via the matrix. Fail-open per map. Deduped against the bundle catalog downstream."""
    from amaterasu.agent import js_api_miner as jm
    out: list[dict] = []
    for mp in maps or []:
        try:
            res = jm.mine_bundles([mp], body_fn=fetch_fn)
            for it in jm.catalog_to_surface(res.get("catalog", []), host, base_url=base_url):
                it["case"] = "recon-endpoint"
                it["source"] = "sourcemap"
                out.append(it)
        except Exception:
            continue
    return out
```

Wire it into the fingerprint block after the secret drain. The fetch tier mirrors the
js-catalog seed (direct for loopback, else proxy):

```python
                        maps = (fp.get("js", {}) or {}).get("sourcemaps", []) or []
                        if maps:
                            try:
                                from amaterasu.agent import js_api_miner as _jm
                                from amaterasu.agent.targeturl import (
                                    loopback_host_egress as _lb, target_url as _turl)
                                _base = _turl(host).rstrip("/")
                                _fetch = _jm._direct_get if _lb(_base) else _jm._proxy_get
                                sm_surf = _sourcemap_surface(maps, host, base_url=_base, fetch_fn=_fetch)
                                if sm_surf:
                                    sd.add_surface(sm_surf)
                            except Exception:
                                pass
```

- [ ] **Step 4: Run to verify pass**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_recon_endpoint_surface.py -q`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add agent/orchestrator.py agent/tests/test_recon_endpoint_surface.py
git commit -m "feat(recon): mine fingerprint sourcemaps for hidden endpoints

.map bodies -> js miner -> matrix surface (source=sourcemap). Fail-open per map."
```

---

## Task 8: Merge triage `suspected` with the seeded surface (union)

**Files:**
- Modify: `agent/orchestrator.py` (worklist raw_items build, lines 809-821)
- Modify: `agent/tests/test_orchestrator_phases.py`

**Interfaces:**
- Consumes: existing `seeded`, `suspected`, `cve_seeds`, `_host_seed_url`, `rank_surface`.
- Produces: `raw_items` that, when a host has seeded surface, ALSO append the top
  `SPECIALIZED_PER_HOST` suspected host-leads (`case="suspected"`), deduped by the
  Worklist key.

- [ ] **Step 1: Write the failing orchestrator test**

Add to `agent/tests/test_orchestrator_phases.py` a test that a host with BOTH seeded
surface and a suspected `xss` class produces a worklist containing an `case="suspected"`
xss host-lead. Use the existing mock-run harness in that file (mirror the nearest
existing worklist/seeded test — search it for `case="seed"` or `suspected` and copy the
fixture setup). Skeleton:

```python
def test_suspected_union_survives_when_surface_exists(tmp_path, monkeypatch):
    # ... build an apex whose subdomain has BOTH:
    #   state["surface"] = [one js-catalog xss lead]  (seeded)
    #   state["suspected"] = [{"vuln_class": "broken-auth", "confidence": 0.6, "signal": "x"}]
    # run the hunt phase with a FakeProvider capturing dispatched leads.
    # assert a lead with case == "suspected" and vuln_class == "broken-auth" was built,
    #   AND the seeded xss lead is also present (the old `elif` dropped the suspected one).
    ...
```

> Look at the existing `test_orchestrator_phases.py` helpers (the module already
> exercises `raw_items`/dispatch with a FakeProvider). Reuse that harness; assert on the
> dispatched `case`/`vuln_class` set rather than re-deriving internals.

- [ ] **Step 2: Run to verify failure**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_orchestrator_phases.py -q -k suspected_union`
Expected: FAIL — the `elif suspected:` branch never runs when `seeded` is truthy.

- [ ] **Step 3: Change `if seeded:` to a union**

In `agent/orchestrator.py` replace the `if seeded:` branch (lines 809-811):

```python
        if seeded:
            seeded = rank_surface(seeded)   # always rank — budget is spent best-first
            raw_items = cve_seeds + [{**s, "seed": None, "case": "seed"} for s in seeded]
```

with:

```python
        if seeded:
            seeded = rank_surface(seeded)   # always rank — budget is spent best-first
            raw_items = cve_seeds + [{**s, "seed": None, "case": "seed"} for s in seeded]
            # UNION (design §6): don't discard triage's suspected classes just because
            # the host has mined surface. Append the top suspected host-leads, deduped
            # by the Worklist key — ranking + budget decide order, not an `elif`.
            _seen = {(r.get("url", ""), r.get("param", ""), r.get("vuln_class", ""))
                     for r in raw_items}
            for s in suspected:
                lead = {"url": _host_seed_url(sub["host"]), "host": sub["host"],
                        "param": "", "vuln_class": s["vuln_class"], "seed": s,
                        "case": "suspected"}
                k = (lead["url"], lead["param"], lead["vuln_class"])
                if k not in _seen:
                    _seen.add(k)
                    raw_items.append(lead)
```

Leave the `elif suspected:` / `elif cve_seeds:` / `else` branches unchanged (they still
handle the no-seeded-surface host).

- [ ] **Step 4: Run to verify pass + full phases suite**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_orchestrator_phases.py -q`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add agent/orchestrator.py agent/tests/test_orchestrator_phases.py
git commit -m "fix(hunt): union triage suspected with seeded surface, stop dropping it

if-seeded/elif-suspected -> union; a triage class (e.g. xss) is hunted whether or not
an endpoint rule also produced it. Deduped by Worklist key."
```

---

## Task 9: Dead-data cleanup — remove write-only intel path

**Files:**
- Modify: `agent/blackboard.py` (remove `Apex.add_intel`, `state["intel"]`)
- Modify: `agent/orchestrator.py` (remove the `apex.add_intel` loop + unused `_hunt_body` intel param)
- Modify: `agent/mcp/amaterasu-mcp.json` (drop `caido`)
- Modify: `agent/tests/test_orchestrator.py` (regression: recall path intact, no `state["intel"]`)

**Interfaces:**
- Consumes: nothing new.
- Produces: `Apex.state` no longer carries an `"intel"` key; `_hunt_body(item, *, carry=…)` signature drops the unused positional `intel`.

> **Scope note:** The LIVE intel path is `fresh_intel → RunMemory (`memory_writer.store.add`) → `mcp__memory__recall``. The blackboard `state["intel"]` copy is write-only, and `_hunt_body` documents its `intel` arg as "no longer rendered" (line 68-71). We remove those two dead uses. We LEAVE `_run_consult`'s `intel` → `_senior_body` (it IS rendered as `RAG INTEL:` for the senior consult — genuine live use, not dead data).

- [ ] **Step 1: Write the failing regression test**

Add to `agent/tests/test_orchestrator.py`:

```python
def test_apex_state_has_no_intel_key(tmp_path):
    from amaterasu.agent.blackboard import Apex
    apex = Apex(tmp_path / "t")
    assert "intel" not in apex.state


def test_apex_has_no_add_intel():
    from amaterasu.agent.blackboard import Apex
    assert not hasattr(Apex, "add_intel")
```

(The existing memory-ingest test — `test_orchestrator_memory_ingest_gate.py` — already
covers that analyst intel still reaches RunMemory; keep it green.)

- [ ] **Step 2: Run to verify failure**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_orchestrator.py -q -k "no_intel or no_add_intel"`
Expected: FAIL — `state` has `"intel": []` and `Apex.add_intel` exists.

- [ ] **Step 3: Remove the blackboard intel copy**

In `agent/blackboard.py`:
- In `Apex.__init__` (line 101) remove `"intel": []` from the initial state dict:
  `"subdomains": [], "confirmed": []}` (drop `"intel": [],`).
- Delete `Apex.add_intel` entirely (lines 131-140).

In `agent/orchestrator.py`:
- Delete the loop at lines 902-903:
  ```python
              for intel in fresh_intel:
                  apex.add_intel(intel)
  ```

- [ ] **Step 4: Drop the unused `_hunt_body` intel param**

In `agent/orchestrator.py` change `_hunt_body`'s signature (line 65) from:

```python
def _hunt_body(item: dict, intel: list[dict], *, carry: str | None = None,
```

to:

```python
def _hunt_body(item: dict, *, carry: str | None = None,
```

Delete the now-stale `intel`/`probe_memory` reference in its docstring (lines 68-71),
keeping the "retrieval-first" explanation. Update the two call sites:
- `_hunt_body_with_advice` (line 234): `... + _hunt_body(item)` (drop `intel`).
- `_hunt_body_with_advice` signature (line 223) still receives `intel` because it also
  forwards to `_session_context_block`? No — it does not use `intel` after this change.
  Keep `_hunt_body_with_advice(item, intel, advice, *, session=None)` signature intact
  (it is called with `intel` positionally at line 293), but its body now ignores `intel`
  for `_hunt_body`. That is fine — `intel` stays a no-op param for call-site
  compatibility, matching how `_run_consult` still passes it to `_senior_body`.

> `grep -n "_hunt_body(" agent/orchestrator.py` — confirm every call passes the new
> signature. Any other caller of `_hunt_body(item, intel …)` must drop the `intel` arg.

- [ ] **Step 5: Drop `caido` from the MCP registry**

Open `agent/mcp/amaterasu-mcp.json`. Remove the `caido` server entry (design §7:
"caido is dropped from the MCP registry unless/until a hunt path calls it; burp is the
proxy"). Leave `hackerone` (operator-optional). Registry edit only.

- [ ] **Step 6: Run the affected suites**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_orchestrator.py agent/tests/test_orchestrator_memory_ingest_gate.py agent/tests/test_consult.py -q`
Expected: PASS — recall path intact, no `state["intel"]`, consult still renders senior intel.

- [ ] **Step 7: Commit**

```bash
git add agent/blackboard.py agent/orchestrator.py agent/mcp/amaterasu-mcp.json agent/tests/test_orchestrator.py
git commit -m "refactor: remove write-only intel blackboard copy + drop caido registry

Live intel path is fresh_intel -> RunMemory -> recall; delete Apex.add_intel +
state[intel] + unused _hunt_body intel arg. Senior consult intel kept (rendered)."
```

---

## Task 10: Full-suite gate + eval acceptance

**Files:** none (verification only).

- [ ] **Step 1: Run the whole agent suite**

Run: `cd amaterasu && python3 -m pytest agent/tests -q`
Expected: PASS (all green). Fix any red before proceeding.

- [ ] **Step 2: Run the cross-package suite**

Run: `cd amaterasu && python3 -m pytest {agent,arsenal,rag,plugin}/tests -q`
Expected: PASS.

- [ ] **Step 3: Mock wiring gate (eval Tier A, $0)**

Run: `cd amaterasu && python3 -m pytest eval/tests -q`
Expected: PASS — confirms surface→lead wiring is intact end-to-end.

- [ ] **Step 4: Acceptance eval (Tier B, real Juice Shop)**

Run (from the PARENT dir, PATH with go tools first):
```bash
PATH=~/gopath/bin:$PATH python3 -m amaterasu.eval.run_eval juice-shop --sha matrix-verify
```
Expected acceptance signals (design §Testing / §Risks): `xss` and `broken-auth` move
OFF zero; injection coverage rises; 0 false positives; runtime stays sub-multi-hour
(no return to the 7.7h regime). Record the result in `eval/results/`.

- [ ] **Step 5: Commit the eval result**

```bash
git add eval/results/
git commit -m "test(eval): matrix-verify Juice Shop acceptance run"
```

---

## Self-Review

**Spec coverage:**

| Spec section | Task |
|---|---|
| §1 Param extraction (`extract_query_params`, `infer_params`, catalog `params`) | Task 2 |
| §2 The matrix (`endpoint_vuln_classes`, rule table as data, skill-filter) | Task 1 |
| §3 Ranking & de-explosion (tiers, per-endpoint cap, dedup, log counts) | Task 1 (cap + tiers), Task 3 (log) |
| §4 Wiring both surface builders through the matrix | Task 3 (js-catalog), Task 4 (crawl) |
| §5 Reuse recon output: fingerprint endpoints → surface | Task 5 |
| §5 Secrets → intel (+ credential-like secret → surface) | Task 6 |
| §5 Sourcemaps → more endpoints | Task 7 |
| §6 Merge triage `suspected` with seeded surface (union) | Task 8 |
| §7 Dead-data cleanup (`add_intel`/`state["intel"]`/intel param; caido drop) | Task 9 |
| §Testing (unit tables, integration, orchestrator, regression) | Tasks 1-9 tests |
| §Testing acceptance eval (`--sha matrix-verify`) | Task 10 |
| §What does NOT change (Worklist key, rank_surface, budget, gates) | preserved — no task touches them |

**Placeholder scan:** Task 8 Step 1 and Task 9 Step 1 reference the existing
`test_orchestrator_phases.py` / `test_orchestrator.py` harnesses rather than inlining a
full fixture, because those suites carry heavy shared setup — the implementer copies the
nearest existing worklist/mock-run test. All code steps that create NEW behavior show
complete code.

**Type consistency:** `endpoint_vuln_classes(ep) -> list[tuple[str, str, int, int]]`
`(class, param, tier, rank)` is consumed identically in Tasks 3, 4, 5, 7. Surface item
shape `{url, host, param, vuln_class, impact_tier, rank_boost, method, resource, case,
source}` matches what `add_surface`/`rank_surface`/Worklist already consume (verified
against `blackboard.add_surface` key `(url, param, vuln_class)` and `rank.rank_surface`
keys `impact_tier`/`rank_boost`). `is_sensitive` has ONE home (`endpoint_matrix`),
re-exported into `js_api_miner`.
