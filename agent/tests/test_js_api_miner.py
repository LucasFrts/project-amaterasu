"""Tests for the JS-bundle API-catalog miner (agent/js_api_miner.py).

The miner extracts API endpoint TEMPLATES (method + normalized path) from JS
bundle text — the surface a hunter that only watches live SPA traffic misses.
Pure functions only; the one integration seam (body_fn) is injected.
"""
from amaterasu.agent import js_api_miner as M


# ── normalize_path ────────────────────────────────────────────────────────────

def test_normalize_template_literal_id():
    assert M.normalize_path("/api/front/users/${t}/favorites") == "/api/front/users/{id}/favorites"


def test_normalize_colon_param_and_brace():
    assert M.normalize_path("/api/v1/users/:userId/config") == "/api/v1/users/{id}/config"
    assert M.normalize_path("/models/{modelId}/kyc") == "/models/{id}/kyc"


def test_normalize_strips_query_and_trailing_slash():
    assert M.normalize_path("/api/front/models/?limit=5") == "/api/front/models"


# ── mine_endpoints ────────────────────────────────────────────────────────────

def test_mine_path_method_object_form():
    js = 'x({path:`/api/v1/users/${e}/storage/session`,method:"GET",format:"json"})'
    assert ("GET", "/api/v1/users/{id}/storage/session") in M.mine_endpoints(js)


def test_mine_path_method_double_quote_form():
    js = 'r({path:"/api/front/support/login",method:"POST"})'
    assert ("POST", "/api/front/support/login") in M.mine_endpoints(js)


def test_mine_http_verb_call_form():
    js = 'let s=await e.get(`/users/${t}/payouts/settings`,n);e.post(`/users/${t}/age-verification`,b)'
    got = M.mine_endpoints(js)
    assert ("GET", "/users/{id}/payouts/settings") in got
    assert ("POST", "/users/{id}/age-verification") in got


def test_mine_ignores_non_api_noise():
    # a bare relative asset path with no verb/method context must not be mined
    js = 'const img="/assets/logo.png"; const css="/style.css";'
    assert M.mine_endpoints(js) == set()


def test_mine_verb_call_with_concat_base():
    # Angular/React/Vue bundles build URLs as base+"/path" — the http verb call
    # arg is NOT a bare quoted path. Must still mine the path template.
    js = 'e.get(this.hostServer+"/rest/user/whoami");t.post(this.host+"/rest/user/login",b)'
    got = M.mine_endpoints(js)
    assert ("GET", "/rest/user/whoami") in got
    assert ("POST", "/rest/user/login") in got


def test_mine_api_root_string_literals():
    # Generic CRUD wrappers reference routes only as string constants (no verb at
    # the call site). Literals under a real API root (/api,/rest,/graphql,/vN,...)
    # are mined; client routes and assets are not.
    js = 'const u="/api/Feedbacks"; const r="/rest/products/search"; ' \
         'const route="/administration"; const img="/assets/x.png";'
    got = M.mine_endpoints(js)
    assert ("GET", "/api/Feedbacks") in got
    assert ("GET", "/rest/products/search") in got
    assert not any(p == "/administration" for _, p in got)   # Angular client route, not API
    assert not any(p.endswith(".png") for _, p in got)       # asset, not API


def test_mine_dedups_across_repeats():
    js = 'e.get(`/a/${x}`);e.get(`/a/${y}`)'
    assert M.mine_endpoints(js) == {("GET", "/a/{id}")}


# ── discover_api_hosts ────────────────────────────────────────────────────────

def test_discover_api_hosts_finds_separate_backend():
    js = 'const B="https://ext.stripchat.com/api/v1";fetch("https://stripchat.com/api/front/x")'
    hosts = M.discover_api_hosts(js)
    assert "ext.stripchat.com" in hosts and "stripchat.com" in hosts


def test_discover_api_hosts_ignores_cdn_without_api():
    js = 'src="https://assets.chapturist.com/assets/main.js"'
    assert "assets.chapturist.com" not in M.discover_api_hosts(js)


# ── extract_script_srcs ───────────────────────────────────────────────────────

def test_extract_script_srcs():
    html = '<script src="https://cdn.x.com/a.js"></script><script src="/b.js" defer></script><script>inline()</script>'
    assert M.extract_script_srcs(html) == ["https://cdn.x.com/a.js", "/b.js"]


# ── is_sensitive ──────────────────────────────────────────────────────────────

def test_is_sensitive_flags_pii_and_money():
    assert M.is_sensitive("/users/{id}/payouts/settings")
    assert M.is_sensitive("/v2/users/{id}/conversations")
    assert M.is_sensitive("/users/{id}/age-verifications")
    assert not M.is_sensitive("/api/front/models/count")


# ── build_catalog ─────────────────────────────────────────────────────────────

def test_build_catalog_sorted_deduped_with_flags():
    a = 'e.get(`/users/${t}/payouts/settings`)'
    b = 'x({path:"/api/front/models/count",method:"GET"})'
    cat = M.build_catalog([a, b])
    assert cat == [
        {"method": "GET", "path": "/api/front/models/count", "sensitive": False, "params": []},
        {"method": "GET", "path": "/users/{id}/payouts/settings", "sensitive": True, "params": ["id"]},
    ]


# ── mine_bundles (integration seam) ───────────────────────────────────────────

def test_mine_bundles_uses_injected_body_fn_and_is_fail_open():
    bodies = {
        "https://cdn/main.js": 'e.post(`/users/${t}/verify`)',
        "https://cdn/broken.js": None,   # body_fn raising must not sink the run
    }
    def body_fn(u):
        v = bodies[u]
        if v is None:
            raise RuntimeError("fetch failed")
        return v
    res = M.mine_bundles(list(bodies), body_fn=body_fn)
    assert {"method": "POST", "path": "/users/{id}/verify", "sensitive": True, "params": ["id"]} in res["catalog"]
    assert res["scanned"] == 1 and res["failed"] == 1


# ── classify_catalog_entry (deterministic surface ranking) ────────────────────

def test_classify_state_changing_sensitive_is_business_logic_tier1():
    # POST to a money endpoint = the highest-value surface (money mutation)
    c = M.classify_catalog_entry({"method": "POST", "path": "/users/{id}/payouts/settings", "sensitive": True})
    assert c == {"vuln_class": "business-logic", "impact_tier": 1, "rank_boost": 3}


def test_classify_state_changing_id_not_sensitive_is_idor_tier1():
    c = M.classify_catalog_entry({"method": "PUT", "path": "/api/front/items/{id}", "sensitive": False})
    assert c == {"vuln_class": "idor", "impact_tier": 1, "rank_boost": 3}


def test_classify_read_id_is_idor_tier2():
    c = M.classify_catalog_entry({"method": "GET", "path": "/users/{id}/favorites", "sensitive": False})
    assert c == {"vuln_class": "idor", "impact_tier": 2, "rank_boost": 2}


def test_classify_read_sensitive_no_id_is_business_logic_tier2():
    c = M.classify_catalog_entry({"method": "GET", "path": "/api/front/wallet/balance", "sensitive": True})
    assert c == {"vuln_class": "business-logic", "impact_tier": 2, "rank_boost": 1}


def test_classify_plain_read_is_generic_floor():
    c = M.classify_catalog_entry({"method": "GET", "path": "/api/front/models/count", "sensitive": False})
    assert c == {"vuln_class": "generic", "impact_tier": 3, "rank_boost": 0}


# ── catalog_to_surface (catalog -> hunt surface items) ────────────────────────

def test_catalog_to_surface_builds_blackboard_items():
    cat = [{"method": "POST", "path": "/users/{id}/payouts/settings", "sensitive": True}]
    items = M.catalog_to_surface(cat, "stripchat.com")
    assert items == [{
        "url": "https://stripchat.com/users/{id}/payouts/settings",
        "host": "stripchat.com", "param": "",
        "vuln_class": "business-logic", "impact_tier": 1, "rank_boost": 3,
        "method": "POST", "resource": "/users/{id}/payouts/settings",
        "case": "js-catalog", "source": "js_api_miner",
    }]


def test_catalog_to_surface_empty_is_empty():
    assert M.catalog_to_surface([], "x.com") == []


def test_catalog_to_surface_honors_full_base_url():
    # HTTP/loopback/nonstandard-port target: surface urls must use the real base,
    # not a hardwired https://host (else the hunter probes the wrong scheme+port).
    cat = [{"method": "GET", "path": "/rest/products/search", "sensitive": False}]
    items = M.catalog_to_surface(cat, "localhost", base_url="http://localhost:3000")
    assert items[0]["url"] == "http://localhost:3000/rest/products/search"
    assert items[0]["host"] == "localhost"


# ── mine_site (page HTML -> catalog, over injected body_fn) ────────────────────

def test_mine_site_extracts_srcs_resolves_and_mines():
    html = '<script src="/main.js"></script><script src="https://cdn.x/vendor.js"></script>'
    bodies = {
        "https://stripchat.com/main.js": 'e.post(`/users/${t}/payouts/settings`)',
        "https://cdn.x/vendor.js": 'x({path:"/api/front/models/count",method:"GET"})',
    }
    res = M.mine_site(html, "stripchat.com", body_fn=lambda u: bodies[u])
    assert res["scanned"] == 2
    assert {"method": "POST", "path": "/users/{id}/payouts/settings", "sensitive": True, "params": ["id"]} in res["catalog"]
    assert {"method": "GET", "path": "/api/front/models/count", "sensitive": False, "params": []} in res["catalog"]


def test_mine_site_resolves_relative_srcs_against_full_base_url():
    # base is a full scheme://host:port URL (loopback eval): relative <script src>
    # must resolve against it, not against https://localhost.
    html = '<script src="/main.js"></script>'
    bodies = {"http://localhost:3000/main.js": 'e.get(`/rest/products/${id}/reviews`)'}
    res = M.mine_site(html, "http://localhost:3000", body_fn=lambda u: bodies[u])
    assert res["scanned"] == 1
    assert {"method": "GET", "path": "/rest/products/{id}/reviews", "sensitive": False, "params": ["id"]} in res["catalog"]


def test_resolve_honors_http_base():
    assert M._resolve("/main.js", "http://localhost:3000") == "http://localhost:3000/main.js"
    assert M._resolve("main.js", "http://localhost:3000") == "http://localhost:3000/main.js"
    # bare host stays https (back-compat with internet targets)
    assert M._resolve("/main.js", "stripchat.com") == "https://stripchat.com/main.js"


# ── extract_query_params, infer_params, build_catalog params ────────────────────

def test_extract_query_params_single():
    js = 'this.http.get(base+"/rest/products/search?q=")'
    assert M.extract_query_params(js).get("/rest/products/search") == ["q"]


def test_extract_query_params_multiple():
    js = 'client.get("/api/list?a=1&b=2")'
    assert M.extract_query_params(js).get("/api/list") == ["a", "b"]


def test_extract_query_params_template_literal_key_dropped():
    # a `${x}` VALUE is fine; only real static keys are captured
    js = 'e.get(`/x?limit=${n}&sort=asc`)'
    got = M.extract_query_params(js).get("/x")
    assert got == ["limit", "sort"]


def test_extract_query_params_none():
    assert M.extract_query_params('e.get("/x")') == {}


def test_infer_params_id_path():
    assert M.infer_params("GET", "/users/{id}") == ["id"]


def test_infer_params_search_path():
    assert M.infer_params("GET", "/products/search") == ["q"]


def test_infer_params_post_body():
    assert M.infer_params("POST", "/feedback") == ["body"]


def test_build_catalog_attaches_params():
    js = 'e.get(base+"/rest/products/search?q=") ; e.post("/api/Feedbacks")'
    cat = {e["path"]: e for e in M.build_catalog([js])}
    assert cat["/rest/products/search"]["params"] == ["q"]
    assert cat["/api/Feedbacks"]["params"] == ["body"]   # POST fallback
