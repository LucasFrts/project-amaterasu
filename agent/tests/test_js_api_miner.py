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


def test_mine_bundles_aggregates_js_libs_across_bundles():
    bodies = {
        "https://cdn/a.js": "/*! jQuery v1.2.3 */",
        "https://cdn/b.js": 'moment.version="2.29.1";',
    }
    res = M.mine_bundles(list(bodies), body_fn=lambda u: bodies[u])
    assert res["js_libs"] == {"jquery": "1.2.3", "moment": "2.29.1"}


def test_mine_bundles_js_libs_empty_when_no_signatures():
    res = M.mine_bundles(["https://cdn/x.js"], body_fn=lambda u: "function f(){}")
    assert res["js_libs"] == {}


# ── catalog_to_surface (catalog -> hunt surface items) ────────────────────────

def test_catalog_to_surface_builds_blackboard_items():
    # Now emits one item per (vuln_class, param) the matrix exposes, not one per endpoint
    cat = [{"method": "POST", "path": "/users/{id}/payouts/settings", "sensitive": True, "params": []}]
    items = M.catalog_to_surface(cat, "stripchat.com")
    # Should have business-logic (money mutation is tier-1), and idor
    keys = {(s["vuln_class"], s["param"]) for s in items}
    assert ("business-logic", "") in keys   # state + sensitive, no params -> money mutation
    # The {id} template is concretized before dispatch (FIX 5): no captured instances, so
    # each (class, param) fans out to the micro-range ids 1..JS_CATALOG_ID_FALLBACK_RANGE.
    from amaterasu.agent.config import JS_CATALOG_ID_FALLBACK_RANGE
    urls = {s["url"] for s in items}
    assert urls == {f"https://stripchat.com/users/{i}/payouts/settings"
                    for i in range(1, JS_CATALOG_ID_FALLBACK_RANGE + 1)}
    assert all(s["seed"] == {"concretized": True, "id_source": "micro_range",
                             "concretized_id": s["url"].rsplit("/", 3)[1]} for s in items)
    assert all(s["case"] == "js-catalog" and s["source"] == "js_api_miner" for s in items)


def test_catalog_to_surface_empty_is_empty():
    assert M.catalog_to_surface([], "x.com") == []


def test_catalog_to_surface_concretizes_id_template():
    # FIX 5: a templated {id} catalog path becomes concrete leads before dispatch.
    cat = [{"method": "GET", "path": "/rest/basket/{id}", "sensitive": False, "params": []}]
    micro = M.catalog_to_surface(cat, "t.com", base_url="https://t.com")
    assert micro and all("{" not in s["url"] for s in micro)
    assert {s["url"] for s in micro} == {f"https://t.com/rest/basket/{i}" for i in (1, 2, 3)}
    assert all(s["seed"] == {"concretized": True, "id_source": "micro_range",
                             "concretized_id": s["url"].rsplit("/", 1)[1]} for s in micro)
    assert all(s["seed"]["concretized_id"] == s["url"].rsplit("/", 1)[1] for s in micro)
    # a captured instance at the same template -> the real id, not the micro-range
    inst = [{"method": "GET", "path": "/rest/basket/:id",
             "url": "https://t.com/rest/basket/4", "params": []}]
    known = M.catalog_to_surface(cat, "t.com", base_url="https://t.com", instances=inst)
    assert {s["url"] for s in known} == {"https://t.com/rest/basket/4"}
    assert all(s["seed"]["id_source"] == "known" for s in known)
    assert all(s["seed"]["concretized_id"] == "4" == s["url"].rsplit("/", 1)[1] for s in known)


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


# ── catalog_to_surface with matrix routing (task 3) ───────────────────────────

def test_catalog_to_surface_emits_xss_and_sqli_on_search_param():
    from amaterasu.agent.js_api_miner import catalog_to_surface

    catalog = [{"method": "GET", "path": "/rest/products/search",
                "sensitive": False, "params": ["q"]}]
    surf = catalog_to_surface(catalog, "juice.test", base_url="http://localhost:3000")
    keys = {(s["url"], s["param"], s["vuln_class"]) for s in surf}
    url = "http://localhost:3000/rest/products/search"
    assert (url, "q", "xss") in keys
    assert (url, "q", "sqli") in keys
    assert all(s["case"] == "js-catalog" and s["source"] == "js_api_miner" for s in surf)


def test_catalog_to_surface_paramless_generic_still_seeds_one_lead():
    from amaterasu.agent.js_api_miner import catalog_to_surface

    catalog = [{"method": "GET", "path": "/api/ping", "sensitive": False, "params": []}]
    surf = catalog_to_surface(catalog, "x.test")
    assert len(surf) == 1
    assert surf[0]["vuln_class"] == "generic"


# ── mine_library_versions (bundle SCA, Task 1.1) ──────────────────────────────

def test_mine_library_versions_jquery_banner_comment():
    js = "/*! jQuery v1.2.3 | (c) OpenJS Foundation */\n(function(){})();"
    assert M.mine_library_versions(js) == {"jquery": "1.2.3"}


def test_mine_library_versions_jquery_plain():
    js = "jQuery v3.6.0 - some bundle text around it"
    assert M.mine_library_versions(js) == {"jquery": "3.6.0"}


def test_mine_library_versions_angular():
    js = 'var x = {}; angular.version = {full: "1.2.3", major: 1};'
    assert M.mine_library_versions(js) == {"angular": "1.2.3"}


def test_mine_library_versions_lodash():
    js = "/**\n * @license\n * Lodash <4.17.21> (c) 2012-2023 ...\n */"
    assert M.mine_library_versions(js) == {"lodash": "4.17.21"}


def test_mine_library_versions_moment():
    js = 'hiddenValue;moment.version="2.29.1";more code'
    assert M.mine_library_versions(js) == {"moment": "2.29.1"}


def test_mine_library_versions_react():
    js = ' * React v18.3.1\n * Copyright (c) Meta Platforms, Inc.'
    assert M.mine_library_versions(js) == {"react": "18.3.1"}


def test_mine_library_versions_vue():
    js = "Vue.version = '3.4.21';"
    assert M.mine_library_versions(js) == {"vue": "3.4.21"}


def test_mine_library_versions_multiple_in_one_bundle():
    js = ("/*! jQuery v1.2.3 */\n"
          "Vue.version = '3.4.21';\n"
          'moment.version="2.29.1";')
    assert M.mine_library_versions(js) == {
        "jquery": "1.2.3", "vue": "3.4.21", "moment": "2.29.1"}


def test_mine_library_versions_no_signature_returns_empty():
    assert M.mine_library_versions("function foo(){ return 1 + 1; }") == {}


def test_mine_library_versions_empty_text():
    assert M.mine_library_versions("") == {}
    assert M.mine_library_versions(None) == {}


# ── mine_body_shapes ────────────────────────────────────────────────────────
# SPAs define the request body they POST directly in client JS. These fields
# are exactly what the improper-input-validation battery templates need a
# `body_shape` for, but js_api_miner historically emitted only a `body`
# sentinel param. mine_body_shapes recovers the field NAMES (never values) so
# the IIV templates can bind on a real SPA with no live capture / OpenAPI spec.

def test_mine_body_shapes_basic_post_object_literal():
    js = 'n.post(this.hostServer+"/api/Feedbacks",{comment:e,rating:t,captcha:a})'
    shapes = M.mine_body_shapes(js)
    assert ("POST", "/api/Feedbacks") in shapes
    fields = shapes[("POST", "/api/Feedbacks")]
    # a generic numeric field name (rating) is typed int so the negative-zero
    # template can bind; the rest default to str.
    assert fields == {"comment": "str", "rating": "int", "captcha": "str"}


def test_mine_body_shapes_quoted_and_shorthand_keys():
    # quoted key ("UserId") and ES6 shorthand ({email, password}) both yield keys
    js = 'http.post("/api/Users",{email,password,"UserId":u})'
    fields = M.mine_body_shapes(js)[("POST", "/api/Users")]
    assert set(fields) == {"email", "password", "UserId"}


def test_mine_body_shapes_nested_object_only_top_level_keys():
    js = '.put("/rest/products/{id}",{name:n,meta:{inner:x,price:9},qty:q})'
    fields = M.mine_body_shapes(js)[("PUT", "/rest/products/{id}")]
    # nested keys (inner/price) never leak; qty (numeric) -> int
    assert fields == {"name": "str", "meta": "str", "qty": "int"}


def test_mine_body_shapes_skips_call_with_no_object_literal():
    js = 'http.post("/api/x", this.buildBody())'
    assert M.mine_body_shapes(js) == {}


def test_mine_body_shapes_skips_call_with_no_quoted_path():
    # a fully template-literal URL yields no plain quoted path -> no target -> skip
    js = 'http.post(`${base}/api/x`,{a:1})'
    assert M.mine_body_shapes(js) == {}


def test_mine_body_shapes_get_is_never_a_body_verb():
    js = 'http.get("/api/x",{params:{a:1}})'
    assert M.mine_body_shapes(js) == {}


def test_mine_body_shapes_unions_fields_across_duplicate_calls():
    js = ('http.post("/api/Feedbacks",{comment:a});'
          'http.post("/api/Feedbacks",{rating:b})')
    fields = M.mine_body_shapes(js)[("POST", "/api/Feedbacks")]
    assert fields == {"comment": "str", "rating": "int"}


def test_mine_body_shapes_empty_and_none():
    assert M.mine_body_shapes("") == {}
    assert M.mine_body_shapes(None) == {}


def test_build_catalog_attaches_mined_body_shape_to_state_endpoint():
    js = 'n.post(base+"/api/Feedbacks",{comment:e,rating:t})'
    cat = M.build_catalog([js])
    fb = [e for e in cat if e["path"] == "/api/Feedbacks" and e["method"] == "POST"]
    assert fb, cat
    assert fb[0].get("body_shape") == {"comment": "str", "rating": "int"}


def test_build_catalog_no_body_shape_key_when_none_mined():
    # a bare GET literal carries no body_shape key at all (back-compat contract)
    js = 'fetch("/api/products")'
    cat = M.build_catalog([js])
    for e in cat:
        assert "body_shape" not in e
