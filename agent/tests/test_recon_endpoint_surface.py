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


def test_fingerprint_endpoint_surface_threads_host_tech_into_matrix():
    # Task 1.2 step 5: the host's fp["server"] (tech/versions) flows into the
    # matrix at this call site -> a tech-conditioned class can appear even on a
    # bare endpoint with no path-based class.
    fp = {"server": {"tech": ["nginx"], "versions": {"nginx": "1.18.0"}},
          "js": {"endpoints": ["https://h.test/api/ping"]}}
    surf = _fingerprint_endpoint_surface(fp, "h.test")
    assert any(s["vuln_class"] == "supply-chain" for s in surf)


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
    surf, libs = _sourcemap_surface(["https://h.test/main.js.map"], "h.test",
                                    base_url="https://h.test", fetch_fn=lambda u: body)
    paths = {s["resource"] for s in surf}
    assert "/rest/adminonly" in paths
    assert all(s["source"] == "sourcemap" for s in surf)
    assert libs == {}


def test_sourcemap_mining_failopen():
    def boom(u):
        raise RuntimeError("no fetch")
    assert _sourcemap_surface(["https://h.test/x.map"], "h.test",
                              base_url="https://h.test", fetch_fn=boom) == ([], {})


def test_sourcemap_mining_yields_js_libs():
    body = '/*! jQuery v1.2.3 */\nfoo.get(base+"/rest/adminonly")'
    surf, libs = _sourcemap_surface(["https://h.test/main.js.map"], "h.test",
                                    base_url="https://h.test", fetch_fn=lambda u: body)
    assert libs == {"jquery": "1.2.3"}
