# SP2 Slice 2 — Worklist Feed + Ranking (Implementation Plan)

> **STATUS: ✅ COMPLETE (2026-07-07).** `classify_endpoint` + `endpoints_to_surface`
> in `agent/crawl.py`, `rank_surface` secondary sort in `agent/rank.py`,
> `agent/tests/test_crawl_surface.py` (10 tests). Full agent suite green (470).
> Next: SP2 Slice 3 (403 JS-bundle→leaklens + linkfinder retire).

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans. Steps use checkbox (`- [ ]`) syntax.

**Goal:** Convert the Slice-1 harvested `Endpoint`s into hunt **surface items** with a deterministic `vuln_class` + impact-first ranking, so the authenticated crawl feeds the existing hunt worklist best-first — no change to the hunt loop.

**Architecture:** `agent/crawl.py` gains `classify_endpoint` (deterministic endpoint-shape → `{vuln_class, impact_tier, rank_boost}`) and `endpoints_to_surface` (Endpoint → surface item(s) the blackboard already understands: `{url, host, param, vuln_class, impact_tier, rank_boost, method, resource, case, source}`, one per param or one bare). `agent/rank.py` `rank_surface` gains a **back-compat secondary sort** on `rank_boost` (default 0 → existing order preserved). The orchestrator feeds `endpoints_to_surface(...)` through its existing `seed_surface` path (already supported) — trivial call site, no loop change.

**Tech Stack:** Python 3.10, pytest. No new deps.

**Parent spec:** `docs/superpowers/specs/2026-07-07-sp2-deep-crawl-endpoint-harvest-design.md` §3.2. **Slice 2 of 4.** Depends on Slice 1 (`agent/crawl.py` Endpoint + harvest) — DONE.

## Global Constraints

- Deterministic classification — rules over the endpoint shape, never LLM.
- Surface item shape must match `blackboard.add_surface` dedup key `(url, param, vuln_class)` and carry `impact_tier` (rank_surface sorts on it). Values never stored (Slice-1 invariant holds — params are key names).
- `rank_surface` change is **back-compat**: items with no `rank_boost` sort exactly as today (stable, by `impact_tier`).

## File Structure

- `agent/crawl.py` — MODIFY. Add `classify_endpoint`, `endpoints_to_surface`.
- `agent/rank.py` — MODIFY. Secondary sort on `rank_boost`.
- `agent/tests/test_crawl_surface.py` — NEW. Classifier + conversion + ranking tests.

---

### Task 1: `classify_endpoint` — deterministic endpoint-shape → vuln_class + tier

**Interfaces:**
- `ID_PARAM` / `AUTH_PATH` / `REDIRECT_PARAM` / `REFLECT_PARAM` / `STATIC_EXT` rule sets.
- `classify_endpoint(ep: dict) -> dict` → `{"vuln_class": str, "impact_tier": int, "rank_boost": int}`. Priority: static asset → generic/floor; auth-ish path → auth-bypass/tier1; redirect param → open-redirect/tier2; state-changing (POST/PUT/PATCH/DELETE) + id param → idor/tier1; id param on xhr/fetch → idor/tier2; reflect param → xss/tier2; state-changing no-id → business-logic/tier2; else generic/tier3.

- [ ] **Step 1: Write failing tests** (`agent/tests/test_crawl_surface.py`):

```python
from amaterasu.agent import crawl as C


def _ep(method="GET", path="/x", params=None, resource="xhr", url=None):
    return {"method": method, "path": path, "params": params or [],
            "resource": resource, "status": 200,
            "url": url or ("https://app.t.com" + path)}


def test_classify_state_changing_id_is_idor_top():
    c = C.classify_endpoint(_ep(method="POST", path="/api/order/12", params=["id"]))
    assert c["vuln_class"] == "idor" and c["impact_tier"] == 1 and c["rank_boost"] >= 2


def test_classify_auth_path():
    c = C.classify_endpoint(_ep(path="/account/password/reset", params=[]))
    assert c["vuln_class"] == "auth-bypass" and c["impact_tier"] == 1


def test_classify_redirect_param():
    c = C.classify_endpoint(_ep(path="/go", params=["redirect_uri"]))
    assert c["vuln_class"] == "open-redirect" and c["impact_tier"] == 2


def test_classify_reflect_param():
    c = C.classify_endpoint(_ep(path="/search", params=["q"]))
    assert c["vuln_class"] == "xss" and c["impact_tier"] == 2


def test_classify_static_is_floor():
    c = C.classify_endpoint(_ep(path="/static/app.js", params=[], resource="script"))
    assert c["impact_tier"] >= 4 and c["rank_boost"] == 0


def test_classify_generic_default():
    c = C.classify_endpoint(_ep(path="/about", params=[]))
    assert c["vuln_class"] == "generic" and c["impact_tier"] == 3
```

- [ ] **Step 2: Run — FAIL** (`classify_endpoint` absent).
  Run: `cd amaterasu && python3 -m pytest agent/tests/test_crawl_surface.py -v`

- [ ] **Step 3: Implement** in `agent/crawl.py`:

```python
_STATIC_EXT = (".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
               ".woff", ".woff2", ".ttf", ".map", ".mp4", ".webp", ".avif")
_STATE_METHODS = ("POST", "PUT", "PATCH", "DELETE")
_AUTH_TOKENS = ("login", "logout", "auth", "oauth", "sso", "saml", "token",
                "session", "password", "passwd", "reset", "mfa", "otp", "2fa")
_REDIRECT_PARAMS = ("redirect", "redirect_uri", "redirecturl", "url", "next",
                    "return", "returnurl", "callback", "continue", "dest",
                    "destination", "goto")
_REFLECT_PARAMS = ("q", "query", "search", "term", "keyword", "s", "name",
                   "message", "comment", "title", "text")


def _is_id_param(name: str) -> bool:
    n = (name or "").lower()
    return (n == "id" or n.endswith("_id") or n.endswith("id")
            or n in ("uid", "uuid", "ref", "oid", "pid", "gid", "account",
                     "order", "invoice", "file", "doc", "object", "key"))


def _is_static(ep: dict) -> bool:
    path = (ep.get("path") or "").lower()
    return path.endswith(_STATIC_EXT) or (ep.get("resource") or "").lower() in ("script", "stylesheet", "image", "font", "media")


def classify_endpoint(ep: dict) -> dict:
    path = (ep.get("path") or "").lower()
    method = (ep.get("method") or "GET").upper()
    params = [str(p) for p in (ep.get("params") or [])]
    state = method in _STATE_METHODS
    has_id = any(_is_id_param(p) for p in params)

    if _is_static(ep):
        return {"vuln_class": "generic", "impact_tier": 4, "rank_boost": 0}
    if any(tok in path for tok in _AUTH_TOKENS):
        return {"vuln_class": "auth-bypass", "impact_tier": 1, "rank_boost": 3}
    if any(p.lower() in _REDIRECT_PARAMS for p in params):
        return {"vuln_class": "open-redirect", "impact_tier": 2, "rank_boost": 2}
    if state and has_id:
        return {"vuln_class": "idor", "impact_tier": 1, "rank_boost": 3}
    if has_id:
        return {"vuln_class": "idor", "impact_tier": 2, "rank_boost": 2}
    if any(p.lower() in _REFLECT_PARAMS for p in params):
        return {"vuln_class": "xss", "impact_tier": 2, "rank_boost": 1}
    if state:
        return {"vuln_class": "business-logic", "impact_tier": 2, "rank_boost": 1}
    return {"vuln_class": "generic", "impact_tier": 3, "rank_boost": 0}
```

- [ ] **Step 4: Run — PASS.**
- [ ] **Step 5: Commit** (`git add agent/crawl.py agent/tests/test_crawl_surface.py`; `feat(crawl): deterministic endpoint-shape classifier`).

---

### Task 2: `endpoints_to_surface` — Endpoint → hunt surface item(s)

**Interfaces:**
- `endpoints_to_surface(endpoints: list[dict], host: str) -> list[dict]` → surface items `{url, host, param, vuln_class, impact_tier, rank_boost, method, resource, case:"authed-endpoint", source:"crawl"}`. One item per param for param-bearing endpoints; one bare (`param=""`) otherwise.

- [ ] **Step 1: Append failing tests:**

```python
def test_endpoints_to_surface_one_item_per_param():
    eps = [_ep(method="POST", path="/api/order/1", params=["id", "note"])]
    items = C.endpoints_to_surface(eps, "app.t.com")
    assert {i["param"] for i in items} == {"id", "note"}
    for i in items:
        assert i["host"] == "app.t.com" and i["case"] == "authed-endpoint"
        assert i["source"] == "crawl" and i["vuln_class"] == "idor"
        assert i["impact_tier"] == 1


def test_endpoints_to_surface_bare_when_no_params():
    items = C.endpoints_to_surface([_ep(path="/account", params=[])], "app.t.com")
    assert len(items) == 1 and items[0]["param"] == ""
```

- [ ] **Step 2: Run — FAIL.**
- [ ] **Step 3: Implement** in `agent/crawl.py`:

```python
def endpoints_to_surface(endpoints: list[dict], host: str) -> list[dict]:
    out: list[dict] = []
    for ep in endpoints or []:
        cls = classify_endpoint(ep)
        params = [str(p) for p in (ep.get("params") or [])] or [""]
        for p in params:
            out.append({
                "url": ep.get("url", ""), "host": host, "param": p,
                "vuln_class": cls["vuln_class"], "impact_tier": cls["impact_tier"],
                "rank_boost": cls["rank_boost"], "method": ep.get("method", "GET"),
                "resource": ep.get("resource", ""), "case": "authed-endpoint",
                "source": "crawl"})
    return out
```

- [ ] **Step 4: Run — PASS.**
- [ ] **Step 5: Commit** (`feat(crawl): endpoints_to_surface — authed surface items for the hunt`).

---

### Task 3: `rank_surface` secondary sort on `rank_boost` (back-compat)

**Interfaces:**
- `rank_surface(surface)` — sort by `(impact_tier asc, -rank_boost)`. Items without `rank_boost` → 0, order unchanged vs today.

- [ ] **Step 1: Append failing test:**

```python
from amaterasu.agent.rank import rank_surface


def test_rank_surface_boost_orders_within_tier():
    surf = [
        {"url": "a", "impact_tier": 2, "rank_boost": 0},
        {"url": "b", "impact_tier": 2, "rank_boost": 2},
        {"url": "c", "impact_tier": 1, "rank_boost": 0},
    ]
    order = [s["url"] for s in rank_surface(surf)]
    assert order == ["c", "b", "a"]        # tier1 first; within tier2, higher boost first


def test_rank_surface_backcompat_no_boost():
    surf = [{"url": "x", "impact_tier": 3}, {"url": "y", "impact_tier": 1}]
    assert [s["url"] for s in rank_surface(surf)] == ["y", "x"]
```

- [ ] **Step 2: Run — FAIL** (boost ignored → `b` not before `a`).
- [ ] **Step 3: Implement** `agent/rank.py`:

```python
def rank_surface(surface: list[dict]) -> list[dict]:
    # lower impact_tier = higher impact = first; within a tier, higher rank_boost
    # first (crawl-signal). Items without rank_boost default 0 -> today's order.
    return sorted(surface, key=lambda s: (s.get("impact_tier", 3), -s.get("rank_boost", 0)))
```

- [ ] **Step 4: Run — PASS + full agent suite regression** (`python3 -m pytest agent/tests -q`).
- [ ] **Step 5: Commit** (`feat(rank): secondary sort on rank_boost (crawl signal, back-compat)`).

---

## Self-Review

**Spec coverage (§3.2):** Endpoint→surface conversion → Task 2. Deterministic vuln_class (rules, not LLM) → Task 1. Ranking (authed/state-changing/id/reflect above root/static) → Task 1 tiers + Task 3 boost. Feed via existing `seed_surface`/`add_surface` — the item shape matches the blackboard key `(url, param, vuln_class)` + carries `impact_tier`; the orchestrator call site (`run(seed_surface=endpoints_to_surface(...))`) is already supported, no loop change. Live crawl drive is Slice-1's deferred seam; wiring the orchestrator `--crawl` entry is integration (next).

**Placeholder scan:** none — every step has complete code.

**Type consistency:** `classify_endpoint(ep) -> {vuln_class, impact_tier, rank_boost}` consumed by `endpoints_to_surface`; surface item carries `impact_tier` + `rank_boost` consumed by `rank_surface`. Matches blackboard `add_surface` dedup key.

**Scope:** the deterministic feed+rank — the correctness of "which authenticated endpoints get hunted first" — fully offline-testable. The orchestrator `--crawl` entry lands with the live driver.
