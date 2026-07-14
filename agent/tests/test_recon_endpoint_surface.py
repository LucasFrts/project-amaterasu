from amaterasu.agent.orchestrator import (
    _fingerprint_endpoint_surface, _credential_surface, _sourcemap_surface)


def test_fingerprint_endpoints_routed_through_matrix():
    fp = {"js": {"endpoints": ["https://h.test/rest/products/search?q=1",
                               "https://h.test/rest/user/login"], "sourcemaps": [], "secrets": []}}
    surf = _fingerprint_endpoint_surface(fp, "h.test")
    got = {(s["param"], s["vuln_class"]) for s in surf}
    assert ("q", "xss") in got and ("q", "sqli") in got     # search?q=
    assert ("", "auth-bypass") in got                        # /login is a spec auth-path token
    assert all(s["case"] == "recon-endpoint" and s["source"] == "fingerprint" for s in surf)


def test_fingerprint_endpoint_surface_empty_when_no_endpoints():
    assert _fingerprint_endpoint_surface({"js": {"endpoints": []}}, "h.test") == []


def test_credential_like_secret_seeds_a_surface_lead():
    secs = [{"rule": "internal-api-base", "url": "https://h.test/config.js",
             "value": "https://internal-api.h.test/v1"}]
    surf = _credential_surface(secs, "h.test")
    assert any(s["source"] == "fingerprint-secret" for s in surf)


def test_credential_surface_accepts_leaklens_str_line_with_endpoint_hint():
    # real producer: agent/fingerprint.py::_leaklens_secrets returns rendered str lines
    secs = ["internal-api-base: https://internal-api.h.test/v1"]
    surf = _credential_surface(secs, "h.test")
    assert len(surf) == 1
    assert surf[0]["source"] == "fingerprint-secret"
    assert surf[0]["url"] == "https://internal-api.h.test/v1"


def test_credential_surface_skips_plain_key_str_line_no_endpoint_hint():
    # plain leaked key, rule has no endpoint hint -> must NOT over-emit a lead
    secs = ["aws-key: https://h.test/main.js [valid]"]
    assert _credential_surface(secs, "h.test") == []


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
