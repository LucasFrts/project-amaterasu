from amaterasu.agent.orchestrator import _fingerprint_endpoint_surface, _credential_surface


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
