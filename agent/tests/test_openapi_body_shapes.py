"""Deterministic OpenAPI/Swagger request-body -> `body_shape` extraction.

The IIV / mass-assignment battery can only bind its `improper-input-validation`
templates to an endpoint that carries an OBSERVED request body (`body_shape`).
Before this, the ONLY source of such a body was explore_bot's live browser
capture -- a qwen-driven flow that routinely captures zero bodies on a real SPA
(the live 19% eval: `_OwnedCDPBackend` opened body-capable, yet
`battery_iiv_bodies=0`, because the bot never completed a real form POST).

A reachable OpenAPI/Swagger spec is a deterministic, machine-readable map of
every POST/PUT/PATCH body the app accepts -- no browser, no LLM. These tests pin
`spec_to_body_shapes` (pure schema -> `{dotted.field: pytype}`) and `mine_host`'s
`body_endpoints`, so the IIV battery gets a bot-independent body feed.
"""
from __future__ import annotations

from amaterasu.agent import openapi_miner as om


# ── Swagger 2.0: `in: body` param schema ────────────────────────────────────

_SWAGGER2 = {
    "swagger": "2.0",
    "basePath": "/api",
    "paths": {
        "/Users": {
            "post": {
                "parameters": [
                    {"in": "body", "name": "body", "schema": {
                        "type": "object",
                        "properties": {
                            "email": {"type": "string"},
                            "password": {"type": "string"},
                            "age": {"type": "integer"},
                        },
                    }},
                ],
            },
        },
        "/Products/{id}": {
            "get": {"parameters": [{"in": "path", "name": "id", "type": "integer"}]},
        },
    },
}


def test_swagger2_body_param_schema_to_shape():
    shapes = om.spec_to_body_shapes(_SWAGGER2)
    by_path = {(s["method"], s["path"]): s["body_shape"] for s in shapes}
    # The POST carries a body -> a typed shape, prefixed with basePath.
    assert ("POST", "/api/Users") in by_path
    assert by_path[("POST", "/api/Users")] == {
        "email": "str", "password": "str", "age": "int"}
    # The GET carries no body -> no body-shape endpoint for it.
    assert ("GET", "/api/Products/:id") not in by_path


# ── OpenAPI 3.x: requestBody.content[json].schema + $ref ─────────────────────

_OAS3 = {
    "openapi": "3.0.1",
    "servers": [{"url": "https://h.example/v1"}],
    "paths": {
        "/Feedbacks": {
            "post": {
                "requestBody": {"content": {"application/json": {"schema": {
                    "$ref": "#/components/schemas/Feedback"}}}},
            },
        },
    },
    "components": {"schemas": {"Feedback": {
        "type": "object",
        "properties": {
            "comment": {"type": "string"},
            "rating": {"type": "integer"},
            "flags": {"type": "boolean"},
            "meta": {"type": "object", "properties": {"ip": {"type": "string"}}},
        },
    }}},
}


def test_oas3_requestbody_ref_resolves_and_flattens_nested():
    shapes = om.spec_to_body_shapes(_OAS3)
    by_path = {(s["method"], s["path"]): s["body_shape"] for s in shapes}
    assert ("POST", "/v1/Feedbacks") in by_path
    shape = by_path[("POST", "/v1/Feedbacks")]
    assert shape["comment"] == "str"
    assert shape["rating"] == "int"
    assert shape["flags"] == "bool"
    # Nested object -> dotted key (same convention as corpus._flatten_json_shape).
    assert shape["meta.ip"] == "str"


def test_body_verb_without_schema_still_binds_with_a_param_only_shape():
    """A body verb whose spec gives NO schema (common in sloppy specs) should
    still yield a body-bearing endpoint -- the privileged-field template binds
    to ANY non-empty body -- using the declared query/path param names as a
    minimal shape rather than being dropped."""
    # A POST that DECLARES a body (requestBody present) but gives no usable
    # schema -- the sloppy-spec case that must still yield a bindable endpoint.
    spec = {"swagger": "2.0", "paths": {"/x": {"post": {
        "requestBody": {"content": {"application/json": {}}}}}}}
    shapes = om.spec_to_body_shapes(spec)
    # No schema AND no params -> a generic placeholder shape, never empty-dropped.
    assert any(s["method"] == "POST" and s["path"] == "/x" for s in shapes)
    shape = next(s["body_shape"] for s in shapes
                 if s["method"] == "POST" and s["path"] == "/x")
    assert shape  # non-empty, so the IIV templates can bind


def test_non_spec_returns_empty():
    assert om.spec_to_body_shapes({"not": "a spec"}) == []
    assert om.spec_to_body_shapes(None) == []


# ── mine_host attaches absolute-URL body_endpoints ──────────────────────────

def test_mine_host_returns_absolute_body_endpoints():
    import json as _json

    def fetch(url):
        # First well-known path wins; serve the swagger2 doc.
        return _json.dumps(_SWAGGER2)

    res = om.mine_host("http://127.0.0.1:3005", body_fn=fetch,
                       allow_fn=lambda u: True)
    beps = res.get("body_endpoints")
    assert beps, "mine_host did not surface any body_endpoints"
    ep = next(e for e in beps if e["path"] == "/api/Users")
    assert ep["method"] == "POST"
    assert ep["url"] == "http://127.0.0.1:3005/api/Users"
    assert ep["body_shape"]["email"] == "str"
