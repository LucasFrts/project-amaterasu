# SP2 Slice 1 — Deterministic Endpoint Harvest Core (Implementation Plan)

> **STATUS: ✅ COMPLETE (2026-07-07).** `agent/crawl.py` + `agent/tests/test_crawl.py`
> (6 offline tests) + `CRAWL_*` constants in `agent/config.py`. Full agent suite
> green (460). Live browser-drive seam (`_default_driver`) left as the integration
> wiring for the next slice. Next: SP2 Slice 2 (worklist feed + ranking).

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Harvest the real, in-scope endpoints an authenticated app calls — driving the SP1 browser layer, reading its network panel, normalizing to deduped path-templated `Endpoint` records + a route map — with the live browser-drive behind an injectable seam so the whole core is unit-tested offline.

**Architecture:** A new `agent/crawl.py` holds the pure harvest core: `normalize_path` (numeric/UUID/hex segments → `:id`), `endpoint_key` (`(method, path_template, sorted(params))`), `to_endpoint` (parse one SP1 `get_network_request` record into an `Endpoint`), `harvest_endpoints` (dedup + scope-gate a list of records), and `crawl_host` (drive the browser deterministically via an injected `driver_fn`, collect records, return `{endpoints, routes}`). Reuses SP1 `browser.parse_network_list` / `parse_network_request`. Values are never stored — param **names only**. No worklist wiring yet (Slice 2), no leaklens bridge (Slice 3), no LLM flow-walk (Slice 4).

**Tech Stack:** Python 3.10, pytest. No new runtime deps (the `mcp` SDK is only touched by the live seam, imported lazily as in SP1 `browser.py`).

**Parent spec:** `docs/superpowers/specs/2026-07-07-sp2-deep-crawl-endpoint-harvest-design.md` (§3.1 harvest, §4 budgets, §6 safety). **Slice 1 of 4.** Depends on SP1 (`agent/browser.py`, `agent/session.py`) — DONE.

## Global Constraints

- Tests run from INSIDE the repo: `cd amaterasu && python3 -m pytest <path>` (conftest roots imports). Runtime `python3 -m amaterasu.…` runs from the PARENT dir.
- **Determinism:** normalization, dedup, budgets, depth are code — never LLM. The live browser-drive is injected (`driver_fn`) so tests never spawn a browser.
- **Secret hygiene (SP1 §4.3):** store param/body **key names only**, never values. No cookie/token/body value reaches `crawl.json`, events, or a report.
- **Scope-gate:** every harvested endpoint's host must pass the injected `in_scope_fn`; out-of-scope endpoints are dropped. Reuse the orchestrator's scope check shape (`in_scope_fn(url) -> bool`).
- **Budgets (§4), as config constants** in `agent/config.py`: `CRAWL_MAX_PAGES` (`max(20, 10*hosts)`, cap 200 — the caller computes; the constant is the cap `200` + floor `20` + per-host factor `10`), `CRAWL_MAX_DEPTH = 3`, `CRAWL_PER_PAGE_REQUESTS = 300`, `CRAWL_TIMEOUT_S = 180`. This slice consumes `CRAWL_MAX_DEPTH` + `CRAWL_PER_PAGE_REQUESTS`; the rest are declared for Slices 2–4.

## File Structure

- `agent/crawl.py` — NEW. `Endpoint` shape + `normalize_path`, `endpoint_key`, `to_endpoint`, `harvest_endpoints`, `crawl_host` (injected `driver_fn`).
- `agent/tests/test_crawl.py` — NEW. Unit tests for all of the above (offline; fixtures reuse SP1 `get_network_request` text).
- `agent/config.py` — MODIFY. Add the four `CRAWL_*` constants.

---

### Task 1: Path normalization + endpoint key

**Files:**
- Create: `agent/crawl.py` (normalization + key only in this task)
- Test: `agent/tests/test_crawl.py`

**Interfaces:**
- Produces:
  - `normalize_path(path: str) -> str` — lowercases nothing (paths are case-sensitive) but replaces each segment that is all-digits, a UUID, or a long hex/base64-ish token with `:id`. `/api/user/12/orders/ab12cd34-...` → `/api/user/:id/orders/:id`.
  - `endpoint_key(ep: dict) -> tuple` — `(ep["method"].upper(), normalize_path(ep["path"]), tuple(sorted(ep.get("params") or [])))`.

- [ ] **Step 1: Write the failing tests.** Create `agent/tests/test_crawl.py`:

```python
from amaterasu.agent import crawl as C


def test_normalize_path_collapses_ids():
    assert C.normalize_path("/api/user/12/orders/34") == "/api/user/:id/orders/:id"
    assert C.normalize_path("/u/ab12cd34-1234-5678-9abc-def012345678/x") == "/u/:id/x"
    assert C.normalize_path("/api/deadbeefcafebabe0123456789abcdef") == "/api/:id"
    assert C.normalize_path("/api/users") == "/api/users"          # word segment kept
    assert C.normalize_path("/") == "/"


def test_endpoint_key_dedups_by_method_template_params():
    a = {"method": "get", "path": "/api/user/12", "params": ["fields", "id"]}
    b = {"method": "GET", "path": "/api/user/99", "params": ["id", "fields"]}
    c = {"method": "POST", "path": "/api/user/12", "params": ["id"]}
    assert C.endpoint_key(a) == C.endpoint_key(b)                  # same template+params
    assert C.endpoint_key(a) != C.endpoint_key(c)                  # method differs
```

- [ ] **Step 2: Run to verify they fail.**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_crawl.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'amaterasu.agent.crawl'`.

- [ ] **Step 3: Implement in `agent/crawl.py`.**

```python
"""SP2 deep-crawl harvest core: drive the SP1 authenticated browser, read its
network panel, and normalize the real in-scope endpoints the app calls into
deduped, path-templated Endpoint records + a route map. Deterministic + offline-
testable; the live browser-drive is an injected seam. Param NAMES only — values
are never stored (secret hygiene)."""
from __future__ import annotations

import re
from urllib.parse import urlparse

_UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
                   r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_HEXLONG = re.compile(r"^[0-9a-fA-F]{16,}$")
_DIGITS = re.compile(r"^\d+$")


def _is_id_segment(seg: str) -> bool:
    return bool(seg) and (bool(_DIGITS.match(seg)) or bool(_UUID.match(seg))
                          or bool(_HEXLONG.match(seg)))


def normalize_path(path: str) -> str:
    if not path or path == "/":
        return path or "/"
    parts = path.split("/")
    out = [":id" if _is_id_segment(p) else p for p in parts]
    return "/".join(out)


def endpoint_key(ep: dict) -> tuple:
    return (str(ep.get("method", "")).upper(),
            normalize_path(str(ep.get("path", ""))),
            tuple(sorted(ep.get("params") or [])))
```

- [ ] **Step 4: Run to verify they pass.**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_crawl.py -v`
Expected: PASS (2 tests).

- [ ] **Step 5: Commit.**

```bash
git add agent/crawl.py agent/tests/test_crawl.py
git commit -m "feat(crawl): path-template normalization + endpoint dedup key"
```

---

### Task 2: `to_endpoint` — parse one network record into an Endpoint

**Files:**
- Modify: `agent/crawl.py` (add `to_endpoint`)
- Test: `agent/tests/test_crawl.py` (append)

**Interfaces:**
- Consumes: SP1 `browser.parse_network_request` output shape `{url, headers}` — but harvest needs method/params/resource/status too, so `to_endpoint` takes a **record** dict `{method, url, resource, status, body_keys}` (the live seam builds these; see Task 4) plus derives `path` + merges query keys into `params`.
- Produces:
  - `Endpoint` = `{"method", "url", "path", "params"(list[str]), "resource", "status"(int)}`.
  - `to_endpoint(rec: dict) -> dict | None` — parse a raw record; return `None` if it has no URL. `params` = sorted unique union of the query-string keys (from the URL) and `rec["body_keys"]` (names only). `path` = URL path.

- [ ] **Step 1: Append the failing test** to `agent/tests/test_crawl.py`:

```python
def test_to_endpoint_merges_query_and_body_keys():
    rec = {"method": "post", "url": "https://app.t.com/api/search?q=x&page=2",
           "resource": "xhr", "status": 200, "body_keys": ["filter", "q"]}
    ep = C.to_endpoint(rec)
    assert ep["method"] == "post" and ep["path"] == "/api/search"
    assert ep["params"] == ["filter", "page", "q"]        # query+body keys, deduped+sorted
    assert ep["resource"] == "xhr" and ep["status"] == 200
    assert "x" not in ep["params"]                        # values never stored


def test_to_endpoint_none_without_url():
    assert C.to_endpoint({"method": "get", "url": ""}) is None
```

- [ ] **Step 2: Run to verify it fails.**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_crawl.py -k to_endpoint -v`
Expected: FAIL — `AttributeError: module 'amaterasu.agent.crawl' has no attribute 'to_endpoint'`.

- [ ] **Step 3: Implement** in `agent/crawl.py`:

```python
from urllib.parse import parse_qs


def to_endpoint(rec: dict) -> dict | None:
    url = str(rec.get("url", "") or "")
    if not url:
        return None
    parsed = urlparse(url)
    query_keys = list(parse_qs(parsed.query).keys())
    body_keys = [str(k) for k in (rec.get("body_keys") or [])]
    params = sorted(set(query_keys) | set(body_keys))
    return {"method": str(rec.get("method", "GET")), "url": url,
            "path": parsed.path or "/", "params": params,
            "resource": str(rec.get("resource", "") or ""),
            "status": int(rec.get("status", 0) or 0)}
```

- [ ] **Step 4: Run to verify it passes.**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_crawl.py -k to_endpoint -v`
Expected: PASS (2 tests).

- [ ] **Step 5: Commit.**

```bash
git add agent/crawl.py agent/tests/test_crawl.py
git commit -m "feat(crawl): to_endpoint — parse a network record (query+body keys, no values)"
```

---

### Task 3: `harvest_endpoints` — scope-gate + dedup a record list

**Files:**
- Modify: `agent/crawl.py` (add `harvest_endpoints`)
- Test: `agent/tests/test_crawl.py` (append)

**Interfaces:**
- Consumes: `to_endpoint` (Task 2), `endpoint_key` (Task 1), an `in_scope_fn(url) -> bool`.
- Produces:
  - `harvest_endpoints(records: list[dict], in_scope_fn) -> list[dict]` — map each record through `to_endpoint`, drop `None`, drop out-of-scope (`not in_scope_fn(url)`), dedup by `endpoint_key` (first wins), return in first-seen order.

- [ ] **Step 1: Append the failing test** to `agent/tests/test_crawl.py`:

```python
def _in_scope(url):
    from urllib.parse import urlparse
    h = (urlparse(url).hostname or "").lower()
    return h == "t.com" or h.endswith(".t.com")


def test_harvest_scope_gates_and_dedups():
    records = [
        {"method": "GET", "url": "https://app.t.com/api/user/1", "resource": "xhr", "status": 200},
        {"method": "GET", "url": "https://app.t.com/api/user/2", "resource": "xhr", "status": 200},  # dup template
        {"method": "GET", "url": "https://evil.io/api/user/1", "resource": "xhr", "status": 200},     # out of scope
        {"method": "POST", "url": "https://app.t.com/api/user/1", "resource": "xhr", "status": 201},  # distinct method
    ]
    eps = C.harvest_endpoints(records, _in_scope)
    assert len(eps) == 2                                   # 2 t.com templates; evil.io dropped
    methods = sorted(e["method"] for e in eps)
    assert methods == ["GET", "POST"]
    assert all("evil.io" not in e["url"] for e in eps)
```

- [ ] **Step 2: Run to verify it fails.**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_crawl.py -k harvest -v`
Expected: FAIL — `harvest_endpoints` absent.

- [ ] **Step 3: Implement** in `agent/crawl.py`:

```python
def harvest_endpoints(records: list[dict], in_scope_fn) -> list[dict]:
    seen: set = set()
    out: list[dict] = []
    for rec in records or []:
        ep = to_endpoint(rec)
        if ep is None or not in_scope_fn(ep["url"]):
            continue
        k = endpoint_key(ep)
        if k in seen:
            continue
        seen.add(k)
        out.append(ep)
    return out
```

- [ ] **Step 4: Run to verify it passes.**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_crawl.py -k harvest -v`
Expected: PASS.

- [ ] **Step 5: Commit.**

```bash
git add agent/crawl.py agent/tests/test_crawl.py
git commit -m "feat(crawl): harvest_endpoints — scope-gate + dedup a record list"
```

---

### Task 4: `crawl_host` — deterministic browser-drive (injected seam) + config constants

**Files:**
- Modify: `agent/crawl.py` (add `crawl_host` + the live driver seam)
- Modify: `agent/config.py` (add `CRAWL_*` constants)
- Test: `agent/tests/test_crawl.py` (append)

**Interfaces:**
- Consumes: `harvest_endpoints` (Task 3); SP1 `browser.parse_network_list` / `parse_network_request` (for the live seam only). `CRAWL_MAX_DEPTH`, `CRAWL_PER_PAGE_REQUESTS` from config.
- Produces:
  - `crawl_host(host, *, in_scope_fn, driver_fn, max_depth=None, session=None) -> dict` — drives a deterministic same-origin crawl: `driver_fn(action, arg)` is the injected browser seam returning records; `crawl_host` calls it to (a) navigate the root, (b) read network records, (c) read same-origin `<a href>` routes from a snapshot, visiting up to depth. Returns `{"host", "endpoints": [...], "routes": [...]}`. In unit tests `driver_fn` is a fake returning canned records/routes — no browser.
  - The live driver (`_default_driver(session)`) — launches the SP1 browser (`browser.launch_argv`, authed), and maps `("navigate", url)` / `("records", None)` / `("routes", None)` to real chrome-devtools-mcp calls via SP1 parsers. Behind the seam; not unit-tested (integration).

- [ ] **Step 1: Add the config constants.** In `agent/config.py`, add (near other tunables):

```python
# SP2 deep-crawl budgets (deterministic; never LLM). See the SP2 design spec §4.
CRAWL_MAX_PAGES_FLOOR = 20
CRAWL_MAX_PAGES_PER_HOST = 10
CRAWL_MAX_PAGES_CAP = 200
CRAWL_MAX_DEPTH = 3
CRAWL_PER_PAGE_REQUESTS = 300
CRAWL_TIMEOUT_S = 180
```

- [ ] **Step 2: Append the failing test** to `agent/tests/test_crawl.py`:

```python
def test_crawl_host_drives_and_harvests():
    calls = []

    def driver_fn(action, arg=None):
        calls.append((action, arg))
        if action == "navigate":
            return None
        if action == "records":
            return [
                {"method": "GET", "url": "https://app.t.com/api/me", "resource": "xhr", "status": 200},
                {"method": "GET", "url": "https://app.t.com/static/app.js", "resource": "script", "status": 200},
            ]
        if action == "routes":
            return ["https://app.t.com/account"]          # one same-origin link
        return None

    out = C.crawl_host("app.t.com", in_scope_fn=_in_scope, driver_fn=driver_fn, max_depth=1)
    assert out["host"] == "app.t.com"
    paths = {e["path"] for e in out["endpoints"]}
    assert "/api/me" in paths and "/static/app.js" in paths
    assert "https://app.t.com/account" in out["routes"]
    assert ("navigate", "https://app.t.com/account") in calls   # followed the in-scope route
```

- [ ] **Step 3: Run to verify it fails.**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_crawl.py -k crawl_host -v`
Expected: FAIL — `crawl_host` absent.

- [ ] **Step 4: Implement** in `agent/crawl.py`:

```python
from amaterasu.agent.config import CRAWL_MAX_DEPTH


def crawl_host(host, *, in_scope_fn, driver_fn, max_depth=None, session=None) -> dict:
    """Deterministic same-origin crawl of one host: navigate the root, harvest
    network records, read in-scope <a href> routes from the snapshot, and visit
    them up to max_depth. driver_fn(action, arg) is the browser seam:
    ("navigate", url) -> None; ("records", None) -> list[record];
    ("routes", None) -> list[url]. Returns {host, endpoints, routes}."""
    depth = CRAWL_MAX_DEPTH if max_depth is None else max_depth
    root = "https://" + host + "/"
    records: list[dict] = []
    routes: list[str] = []
    visited: set = set()

    frontier = [(root, 0)]
    while frontier:
        url, d = frontier.pop(0)
        if url in visited or not in_scope_fn(url):
            continue
        visited.add(url)
        driver_fn("navigate", url)
        for rec in (driver_fn("records", None) or []):
            records.append(rec)
        for link in (driver_fn("routes", None) or []):
            if link not in routes and in_scope_fn(link):
                routes.append(link)
            if d < depth and link not in visited:
                frontier.append((link, d + 1))

    return {"host": host, "endpoints": harvest_endpoints(records, in_scope_fn),
            "routes": routes}
```

Add the live driver seam (imported lazily; not unit-tested):

```python
def _default_driver(session=None, apex=None, apex_dir=None, in_patterns=None):
    """Live browser seam: drive the SP1 authenticated browser and map crawl
    actions to chrome-devtools-mcp calls. Integration path — not unit-tested."""
    from amaterasu.agent import browser as B

    def driver(action, arg=None):  # pragma: no cover - integration
        raise NotImplementedError(
            "live browser-drive is wired against the SP1 browser MCP session; "
            "unit tests inject driver_fn. See SP2 slice-2/integration.")
    return driver
```

- [ ] **Step 5: Run to verify it passes + full crawl suite + regressions.**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_crawl.py -v`
Expected: PASS (7 tests). Then `python3 -m pytest agent/tests -q` — no regressions (crawl.py is additive; config constants are new names).

- [ ] **Step 6: Commit.**

```bash
git add agent/crawl.py agent/config.py agent/tests/test_crawl.py
git commit -m "feat(crawl): crawl_host deterministic same-origin drive + crawl budgets"
```

---

## Self-Review

**Spec coverage (Slice 1 portion):** Endpoint model + normalize + dedup (§3.1) → Tasks 1–3. Same-origin deterministic crawl + route map + depth budget (§3.1, §4) → Task 4. Scope-gate (§6.2) → Task 3 (`in_scope_fn` drop) + Task 4 (frontier gate). Secret hygiene — names only (§6.3) → Task 2 (`to_endpoint` stores query/body **keys**, never values; asserted). The live browser-drive seam is injectable (matches SP1) — the real chrome-devtools-mcp drive is deferred to the integration/Slice-2 wiring, isolated behind `_default_driver`. Worklist feed + ranking (§3.2), 403→leaklens (§3.3), flow-walk (§3.4) are **Slices 2–4**, out of this plan.

**Placeholder scan:** `_default_driver` intentionally raises `NotImplementedError` with a directed message — the live MCP drive reuses the SP1 `browser` session pattern and is integration-only; unit tests inject `driver_fn`, so nothing in this slice depends on it. Every pure function carries complete code + offline tests.

**Type consistency:** `Endpoint` = `{method,url,path,params,resource,status}` throughout — `to_endpoint` (Task 2) produces it, `endpoint_key` (Task 1) + `harvest_endpoints` (Task 3) consume it, `crawl_host` (Task 4) returns `{host, endpoints:[Endpoint], routes:[str]}`. `driver_fn(action, arg) -> None|list` shape matches its fake (Task 4) and the seam. `in_scope_fn(url) -> bool` matches the orchestrator's scope-check shape.

**Scope:** Slice 1 is the deterministic harvest core — independently valuable (it defines + validates endpoint normalization/dedup/scope-gating, the load-bearing correctness of SP2) and fully offline-testable. The live browser-drive and the worklist feed land in the next slices without reworking this core.
