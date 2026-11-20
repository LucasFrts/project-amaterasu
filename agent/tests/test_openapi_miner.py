"""Tests for the OpenAPI/Swagger spec miner (agent/openapi_miner.py).

Mirrors the JS-bundle miner (agent/js_api_miner.py): parse an exposed
Swagger 2.0 / OpenAPI 3.x spec into the SAME `{method, path, sensitive, params}`
catalog shape, then into the SAME surface-item shape — so triage/hunt/auth_hunt
consume spec-seeded endpoints with no further change.

Pure functions only; the one integration seam (body_fn) is injected, so tests
never touch the network.
"""
import json

from amaterasu.agent import openapi_miner as M


# ── load_spec ─────────────────────────────────────────────────────────────────

def test_load_spec_json():
    spec = M.load_spec('{"swagger":"2.0","paths":{}}')
    assert spec and spec["swagger"] == "2.0"


def test_load_spec_yaml():
    spec = M.load_spec("openapi: 3.0.1\npaths:\n  /x:\n    get: {}\n")
    assert spec and spec["openapi"] == "3.0.1"


def test_load_spec_passthrough_dict():
    d = {"openapi": "3.1.0", "paths": {}}
    assert M.load_spec(d) is d


def test_load_spec_malformed_returns_none():
    assert M.load_spec("}{ not json or yaml : : [") is None
    assert M.load_spec("") is None
    assert M.load_spec("just a bare string") is None  # not a mapping


def test_is_openapi_spec():
    assert M.is_openapi_spec({"swagger": "2.0", "paths": {}})
    assert M.is_openapi_spec({"openapi": "3.0.0", "paths": {}})
    assert not M.is_openapi_spec({"paths": {}})
    assert not M.is_openapi_spec({"hello": "world"})


# ── base_prefixes (basePath / servers) ────────────────────────────────────────

def test_base_prefix_swagger_basepath():
    assert M.base_prefixes({"swagger": "2.0", "basePath": "/api/v2"}) == ["/api/v2"]


def test_base_prefix_swagger_default_empty():
    assert M.base_prefixes({"swagger": "2.0"}) == [""]


def test_base_prefix_openapi_servers_path_only():
    spec = {"openapi": "3.0.0",
            "servers": [{"url": "https://api.example.com/v3"}, {"url": "/internal"}]}
    assert M.base_prefixes(spec) == ["/v3", "/internal"]


def test_base_prefix_openapi_root_server_is_empty():
    spec = {"openapi": "3.0.0", "servers": [{"url": "https://api.example.com/"}]}
    assert M.base_prefixes(spec) == [""]


# ── spec_to_catalog: Swagger 2.0 ──────────────────────────────────────────────

def test_catalog_swagger2_methods_params_and_prefix():
    spec = {
        "swagger": "2.0",
        "basePath": "/api/v1",
        "paths": {
            "/users/{id}": {
                "get": {"parameters": [
                    {"name": "id", "in": "path"},
                    {"name": "expand", "in": "query"},
                ]},
                "delete": {},
            },
            "/products": {
                "get": {"parameters": [{"name": "q", "in": "query"}]},
            },
        },
    }
    cat = M.spec_to_catalog(spec)
    by = {(e["method"], e["path"]): e for e in cat}
    assert ("GET", "/api/v1/users/{id}") in by
    assert by[("GET", "/api/v1/users/{id}")]["params"] == ["expand"]
    assert ("DELETE", "/api/v1/users/{id}") in by
    assert ("GET", "/api/v1/products") in by
    assert by[("GET", "/api/v1/products")]["params"] == ["q"]


def test_catalog_marks_sensitive_path():
    spec = {"swagger": "2.0", "paths": {"/account/password": {"post": {}}}}
    cat = M.spec_to_catalog(spec)
    assert cat and cat[0]["sensitive"] is True


def test_catalog_infer_params_fallback_for_body_verb():
    # POST with no query params -> body sentinel (same as js miner infer_params)
    spec = {"swagger": "2.0", "paths": {"/orders": {"post": {}}}}
    cat = M.spec_to_catalog(spec)
    assert cat[0]["params"] == ["body"]


# ── spec_to_catalog: OpenAPI 3.x ──────────────────────────────────────────────

def test_catalog_openapi3_servers_prefix_and_query():
    spec = {
        "openapi": "3.0.1",
        "servers": [{"url": "https://h/rest"}],
        "paths": {
            "/search": {
                "get": {"parameters": [{"name": "term", "in": "query"}]},
            },
        },
    }
    cat = M.spec_to_catalog(spec)
    e = cat[0]
    assert e["method"] == "GET"
    assert e["path"] == "/rest/search"
    assert "term" in e["params"]


def test_catalog_openapi3_path_level_params_inherited():
    spec = {
        "openapi": "3.0.0",
        "paths": {
            "/items/{itemId}": {
                "parameters": [{"name": "itemId", "in": "path"},
                               {"name": "fields", "in": "query"}],
                "get": {},
            },
        },
    }
    cat = M.spec_to_catalog(spec)
    e = cat[0]
    assert e["path"] == "/items/{id}"
    assert "fields" in e["params"]


# ── robustness ────────────────────────────────────────────────────────────────

def test_catalog_skips_malformed_entries_never_crashes():
    spec = {
        "openapi": "3.0.0",
        "paths": {
            "/good": {"get": {}},
            "/bad": "not-a-dict",
            "/weird": {"get": "also-not-a-dict", "post": {}},
            123: {"get": {}},            # non-str path key
        },
    }
    cat = M.spec_to_catalog(spec)
    paths = {e["path"] for e in cat}
    assert "/good" in paths
    assert "/weird" in paths          # post survives even though get is junk
    # no crash, bad entries simply skipped


def test_catalog_empty_or_no_paths():
    assert M.spec_to_catalog({"openapi": "3.0.0"}) == []
    assert M.spec_to_catalog({}) == []
    assert M.spec_to_catalog(None) == []


# ── catalog_to_surface mirrors js_api_miner shape ─────────────────────────────

def test_surface_shape_matches_js_miner_fields():
    cat = [{"method": "GET", "path": "/api/account/orders/{id}",
            "sensitive": True, "params": ["id"]}]
    surf = M.catalog_to_surface(cat, "example.com")
    assert surf, "expected at least one surface item"
    it = surf[0]
    # same keys the js miner emits, so downstream consumes unchanged
    for key in ("url", "host", "param", "vuln_class", "impact_tier",
                "rank_boost", "method", "resource"):
        assert key in it
    assert it["host"] == "example.com"
    assert it["url"].startswith("https://example.com/")
    # tagged as spec-sourced so telemetry distinguishes it from js-catalog
    assert it["source"] == "openapi_miner"
    assert it["case"] == "openapi-spec"


def test_surface_honors_base_url():
    cat = [{"method": "GET", "path": "/api/x", "sensitive": False, "params": ["q"]}]
    surf = M.catalog_to_surface(cat, "localhost", base_url="http://localhost:3000")
    assert surf
    assert surf[0]["url"].startswith("http://localhost:3000/")


# ── mine_host: fetch + scope-gate + fail-open ─────────────────────────────────

def test_mine_host_finds_first_spec_and_honors_allow_fn():
    spec = json.dumps({"swagger": "2.0", "basePath": "/api",
                       "paths": {"/users/{id}": {"get": {}}}})
    fetched = []

    def body_fn(url):
        fetched.append(url)
        if url.endswith("/swagger.json"):
            return spec
        raise FileNotFoundError(url)  # 404s on the others

    res = M.mine_host("https://t.example.com", body_fn=body_fn)
    assert res["catalog"]
    assert res["spec_url"].endswith("/swagger.json")
    assert ("GET", "/api/users/{id}") in {(e["method"], e["path"]) for e in res["catalog"]}


def test_mine_host_scope_gate_blocks_out_of_scope():
    def body_fn(url):
        raise AssertionError("must not fetch when allow_fn denies")

    res = M.mine_host("https://evil.example.com", body_fn=body_fn,
                      allow_fn=lambda url: False)
    assert res["catalog"] == []
    assert res["spec_url"] is None


def test_mine_host_fail_open_on_all_errors():
    def body_fn(url):
        raise TimeoutError(url)

    res = M.mine_host("https://t.example.com", body_fn=body_fn)
    assert res["catalog"] == []
    assert res["spec_url"] is None
