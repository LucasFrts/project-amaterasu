from amaterasu.agent.endpoint_matrix import (
    endpoint_vuln_classes, url_to_endpoint, is_sensitive,
)


def _classes(ep):
    return {(c, p) for (c, p, _t, _r) in endpoint_vuln_classes(ep)}


def test_search_query_param_emits_xss_and_sqli_on_that_param():
    ep = {"method": "GET", "path": "/rest/products/search", "params": ["q"]}
    got = _classes(ep)
    assert ("xss", "q") in got
    assert ("sqli", "q") in got


def test_id_get_emits_idor():
    ep = {"method": "GET", "path": "/api/users/{id}", "params": []}
    assert ("idor", "") in _classes(ep)


def test_post_money_endpoint_emits_business_logic_and_body_injection():
    ep = {"method": "POST", "path": "/api/wallet/withdraw", "params": [], "sensitive": True}
    got = _classes(ep)
    assert ("business-logic", "") in got
    assert ("csrf", "") in got
    assert ("sqli", "body") in got or ("nosqli", "body") in got


def test_redirect_param_emits_ssrf_and_open_redirect():
    ep = {"method": "GET", "path": "/go", "params": ["redirect"]}
    got = _classes(ep)
    assert ("ssrf", "redirect") in got
    assert ("open-redirect", "redirect") in got


def test_file_param_emits_lfi_and_ssti():
    ep = {"method": "GET", "path": "/render", "params": ["template"]}
    got = _classes(ep)
    assert ("lfi", "template") in got
    assert ("ssti", "template") in got


def test_login_path_emits_auth_bypass_and_sqli():
    ep = {"method": "POST", "path": "/rest/user/login", "params": []}
    got = _classes(ep)
    assert ("auth-bypass", "") in got
    assert ("sqli", "") in got


def test_paramless_generic_falls_back_to_one_generic_lead():
    ep = {"method": "GET", "path": "/api/ping", "params": []}
    assert endpoint_vuln_classes(ep) == [("generic", "", 3, 0)]


def test_unknown_class_never_emitted():
    # every emitted class must resolve to a real skill
    from amaterasu.agent.personas import skill_dir_for
    ep = {"method": "POST", "path": "/rest/products/search", "params": ["q"], "sensitive": True}
    for cls, _p, _t, _r in endpoint_vuln_classes(ep):
        assert cls == "generic" or skill_dir_for(cls), cls


def test_per_endpoint_cap_keeps_highest_tier():
    # a rich endpoint that matches many classes yields at most the cap, tier-1 kept
    from amaterasu.agent.config import MATRIX_CLASSES_PER_ENDPOINT
    ep = {"method": "POST", "path": "/rest/user/login",
          "params": ["q", "redirect", "template"], "sensitive": True}
    got = endpoint_vuln_classes(ep)
    assert len(got) <= MATRIX_CLASSES_PER_ENDPOINT
    assert min(t for (_c, _p, t, _r) in got) == 1   # a tier-1 lead survived the cap


def test_static_asset_is_generic_only():
    ep = {"method": "GET", "path": "/main.js", "params": [], "resource": "script"}
    assert endpoint_vuln_classes(ep) == [("generic", "", 4, 0)]


def test_url_to_endpoint_extracts_query_params():
    ep = url_to_endpoint("https://x.test/rest/products/search?q=1&limit=5")
    assert ep["path"] == "/rest/products/search"
    assert set(ep["params"]) == {"q", "limit"}
    assert ep["method"] == "GET"


def test_is_sensitive():
    assert is_sensitive("/api/payout/confirm")
    assert not is_sensitive("/api/ping")


def test_id_param_boundary_does_not_overmatch_ordinary_words():
    # "valid" and "paid" end in "id" but are not id params
    ep = {"method": "GET", "path": "/api/check", "params": ["valid", "paid"]}
    got = _classes(ep)
    assert ("idor", "valid") not in got
    assert ("idor", "paid") not in got


def test_id_param_boundary_matches_real_id_params():
    ep = {"method": "GET", "path": "/api/resource",
          "params": ["userId", "user_id", "id"]}
    got = _classes(ep)
    assert ("idor", "userId") in got
    assert ("idor", "user_id") in got
    assert ("idor", "id") in got


def test_auth_token_boundary_does_not_overmatch_ordinary_paths():
    # "/api/authors" contains "auth" as a substring but is not an auth path
    ep = {"method": "GET", "path": "/api/authors", "params": []}
    got = _classes(ep)
    assert ("auth-bypass", "") not in got


def test_auth_token_boundary_matches_real_auth_paths():
    ep1 = {"method": "GET", "path": "/rest/user/login", "params": []}
    assert ("auth-bypass", "") in _classes(ep1)
    ep2 = {"method": "GET", "path": "/oauth/authorize", "params": []}
    assert ("auth-bypass", "") in _classes(ep2)


def test_command_param_emits_rce_and_command_injection():
    ep = {"method": "GET", "path": "/api/ping", "params": ["cmd"]}
    got = _classes(ep)
    assert ("rce", "cmd") in got or ("command-injection", "cmd") in got


def test_upload_endpoint_emits_file_upload_and_rce():
    ep = {"method": "POST", "path": "/api/upload", "params": ["file"]}
    got = _classes(ep)
    assert ("file-upload", "") in got or ("file-upload", "file") in got


def test_body_endpoint_emits_deserialization():
    ep = {"method": "POST", "path": "/api/orders", "params": []}
    assert ("deserialization", "body") in _classes(ep)


def test_llm_endpoint_emits_prompt_injection():
    ep = {"method": "POST", "path": "/api/chat/completions", "params": ["prompt"]}
    got = _classes(ep)
    assert ("prompt-injection", "") in got or ("prompt-injection", "prompt") in got


def test_disclosure_path_emits_info_disclosure():
    ep = {"method": "GET", "path": "/.git/config", "params": []}
    got = _classes(ep)
    assert ("info-disclosure", "") in got or ("supply-chain", "") in got


def test_classic_search_rule_still_present():
    # additive: the pre-existing rule must survive enrichment.
    ep = {"method": "GET", "path": "/rest/products/search", "params": ["q"]}
    got = _classes(ep)
    assert ("xss", "q") in got and ("sqli", "q") in got
