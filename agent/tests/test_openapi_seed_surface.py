"""Orchestrator wiring for the OpenAPI/Swagger spec seed helper
(`_openapi_seed_surface`): fetch is scope-gated + injectable, the parsed
catalog folds into the same seed-surface worklist the js/crawl seeds do, and
every failure path degrades to None (fingerprint surface only)."""
from __future__ import annotations

import json

from amaterasu.agent import orchestrator as orch


def _swagger(base_path="/api"):
    return json.dumps({
        "swagger": "2.0",
        "basePath": base_path,
        "paths": {
            "/users/{id}/orders": {"get": {"parameters": [
                {"name": "id", "in": "path"},
                {"name": "status", "in": "query"},
            ]}},
            "/account/password": {"post": {}},
        },
    })


def test_openapi_seed_folds_into_worklist(tmp_path):
    def fetch(url):
        if url.endswith("/swagger.json"):
            return _swagger()
        raise FileNotFoundError(url)

    seed = orch._openapi_seed_surface(
        "api.example.com", apex_dir=tmp_path, in_scope=["api.example.com"],
        out_scope=[], fetch_fn=fetch, base_url="https://api.example.com")
    assert seed, "expected spec-seeded surface items"
    assert all(it["source"] == "openapi_miner" for it in seed)
    assert all(it["case"] == "openapi-spec" for it in seed)
    # endpoints were actually parsed out of the spec
    resources = {it["resource"] for it in seed}
    assert "/api/users/{id}/orders" in resources
    # catalog persisted for the report / later runs
    saved = json.loads((tmp_path / "recon" / "openapi_catalog.json").read_text())
    assert saved["spec_url"].endswith("/swagger.json")


def test_openapi_seed_scope_gated_fail_closed(tmp_path):
    # in_scope does NOT cover the apex -> ScopeGate denies every spec URL ->
    # nothing is fetched and nothing is seeded.
    def fetch(url):
        raise AssertionError("must not fetch an out-of-scope spec URL")

    seed = orch._openapi_seed_surface(
        "evil.example.com", apex_dir=tmp_path, in_scope=["only.other.com"],
        out_scope=[], fetch_fn=fetch, base_url="https://evil.example.com")
    assert seed is None


def test_openapi_seed_fail_open_no_spec(tmp_path):
    def fetch(url):
        raise TimeoutError(url)  # every candidate 404s/times out

    seed = orch._openapi_seed_surface(
        "api.example.com", apex_dir=tmp_path, in_scope=["api.example.com"],
        out_scope=[], fetch_fn=fetch, base_url="https://api.example.com")
    assert seed is None
