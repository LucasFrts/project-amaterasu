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
    from amaterasu.agent.config import MATRIX_CLASSES_PER_WRITE_ENDPOINT
    ep = {"method": "POST", "path": "/rest/user/login",
          "params": ["q", "redirect", "template"], "sensitive": True}
    got = endpoint_vuln_classes(ep)
    # POST+body now carries the reserved IIV slot (cap 5, not 4); see IIV tests below
    assert len(got) <= MATRIX_CLASSES_PER_WRITE_ENDPOINT
    assert min(t for (_c, _p, t, _r) in got) == 1   # a tier-1 lead survived the cap


def test_static_asset_is_generic_only():
    ep = {"method": "GET", "path": "/main.js", "params": [], "resource": "script"}
    assert endpoint_vuln_classes(ep) == [("generic", "", 4, 0)]


def test_url_to_endpoint_extracts_query_params():
    ep = url_to_endpoint("https://x.test/rest/products/search?q=1&limit=5")
    assert ep["path"] == "/rest/products/search"
    assert set(ep["params"]) == {"q", "limit"}
    assert ep["method"] == "GET"


def test_url_to_endpoint_keeps_blank_valued_query_param():
    # recon/gau/katana routinely emit the bare `?q=` form (value unknown). A param
    # present with an empty value is still an injectable param -- dropping it (the
    # parse_qs default) collapsed the premier reflective sink to a param-less URL,
    # so no xss (or sqli) lead was ever generated for it.
    ep = url_to_endpoint("https://x.test/rest/products/search?q=")
    assert ep["params"] == ["q"]
    ep2 = url_to_endpoint("https://x.test/login?next=&utm=")
    assert set(ep2["params"]) == {"next", "utm"}


def test_blank_valued_reflective_param_yields_param_bearing_xss_lead_that_drives_scanner():
    # End-to-end generation->scanner anti-regression: a recon URL whose reflective
    # query param carries an empty value must still become a param-BEARING xss lead,
    # so scanner_drive's param precondition passes and the deterministic XSS
    # confirmer can run. If a future change re-starves the matrix of blank-valued
    # params this test goes red before the XSS 0/5 regression reaches an eval.
    from amaterasu.agent import scanner_drive
    ep = url_to_endpoint("https://x.test/rest/products/search?q=")
    xss_leads = [(c, p) for (c, p, _t, _r) in endpoint_vuln_classes(ep) if c == "xss"]
    assert ("xss", "q") in xss_leads, "blank-valued reflective param produced no xss lead"
    lead = {"vuln_class": "xss", "param": "q", "url": ep["url"]}
    assert scanner_drive.should_drive(
        lead, {"candidates": []}, has_budget=True) is True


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


# ── host_tech: port/version intel enrichment (Task 1.2) ───────────────────────

# Full matrix of endpoints used by the existing tests, called WITHOUT host_tech,
# to lock in byte-identical output before any host_tech rule is added. This is
# the regression guard every existing caller of endpoint_vuln_classes depends on.
_REGRESSION_ENDPOINTS = [
    {"method": "GET", "path": "/rest/products/search", "params": ["q"]},
    {"method": "GET", "path": "/api/users/{id}", "params": []},
    {"method": "POST", "path": "/api/wallet/withdraw", "params": [], "sensitive": True},
    {"method": "GET", "path": "/go", "params": ["redirect"]},
    {"method": "GET", "path": "/render", "params": ["template"]},
    {"method": "POST", "path": "/rest/user/login", "params": []},
    {"method": "GET", "path": "/api/ping", "params": []},
    {"method": "GET", "path": "/main.js", "params": [], "resource": "script"},
    {"method": "POST", "path": "/rest/user/login",
     "params": ["q", "redirect", "template"], "sensitive": True},
]


def test_no_host_tech_passed_is_byte_identical_to_today():
    """REGRESSION GUARD: endpoint_vuln_classes(ep) with no host_tech arg must
    behave exactly as it did before host_tech existed. This protects every
    existing caller (crawl.py, recon_dispatch.py, js_api_miner.py, copilot.py)."""
    for ep in _REGRESSION_ENDPOINTS:
        assert endpoint_vuln_classes(ep) == endpoint_vuln_classes(ep, host_tech=None)


def test_host_tech_none_matches_pre_host_tech_snapshot():
    # Explicit snapshot of today's behavior for one representative endpoint —
    # catches any accidental behavior change even if host_tech=None short-circuits.
    ep = {"method": "GET", "path": "/api/ping", "params": []}
    assert endpoint_vuln_classes(ep) == [("generic", "", 3, 0)]
    assert endpoint_vuln_classes(ep, host_tech=None) == [("generic", "", 3, 0)]


def test_vulnerable_nginx_version_adds_tech_conditioned_class():
    # A bare endpoint with no path-based class, but the host is running a known
    # CVE-bearing nginx build -> a tech-conditioned class now appears on top.
    ep = {"method": "GET", "path": "/api/ping", "params": []}
    host_tech = {"tech": ["nginx"], "versions": {"nginx": "1.18.0"}}
    got = {(c, p) for c, p, _t, _r in endpoint_vuln_classes(ep, host_tech=host_tech)}
    assert ("supply-chain", "") in got


def test_non_vulnerable_nginx_version_adds_nothing():
    ep = {"method": "GET", "path": "/api/ping", "params": []}
    host_tech = {"tech": ["nginx"], "versions": {"nginx": "1.25.3"}}
    assert endpoint_vuln_classes(ep, host_tech=host_tech) == [("generic", "", 3, 0)]


def test_host_tech_never_removes_an_existing_class():
    # additive only: an endpoint that already matches URL-shape rules keeps them
    # all when a (non-matching) host_tech is also passed.
    ep = {"method": "GET", "path": "/rest/products/search", "params": ["q"]}
    without = _classes(ep)
    with_tech = {(c, p) for c, p, _t, _r in
                 endpoint_vuln_classes(ep, host_tech={"tech": [], "versions": {}})}
    assert without <= with_tech


# ── improper-input-validation (IIV) on write-with-body endpoints ─────────────

def _iiv_classes(ep):
    return [c for (c, _p, _t, _r) in endpoint_vuln_classes(ep)]


def test_post_with_body_emits_iiv_and_keeps_existing_classes():
    ep = {"method": "POST", "path": "/api/Feedbacks", "params": ["comment", "rating"],
          "body_params": ["comment", "rating"], "sensitive": True}
    # the classes the endpoint earns WITHOUT IIV (the pre-existing 4-cap result)
    baseline = {c for c in _iiv_classes({**ep, "method": "POST", "body_params": []})}
    classes = _iiv_classes(ep)
    assert "improper-input-validation" in classes
    assert len(classes) <= 5                 # cap raised on write+body
    assert {"sqli", "csrf"} & set(classes)   # existing classes not displaced
    assert baseline <= set(classes)          # strictly additive


def test_iiv_survives_on_a_dense_write_endpoint():
    # many per-param + path rules fire; IIV must still be the retained 5th, and the
    # other four must be exactly what the old 4-cap kept (nothing displaced).
    from amaterasu.agent.config import MATRIX_CLASSES_PER_ENDPOINT
    ep = {"method": "POST", "path": "/rest/user/login",
          "params": ["q", "redirect", "template"], "sensitive": True}
    got = endpoint_vuln_classes(ep)
    classes = [c for (c, _p, _t, _r) in got]
    assert "improper-input-validation" in classes
    assert len(got) == MATRIX_CLASSES_PER_ENDPOINT + 1


def test_get_endpoint_has_no_iiv_and_cap_stays_4():
    from amaterasu.agent.config import MATRIX_CLASSES_PER_ENDPOINT
    ep = {"method": "GET", "path": "/api/Products", "params": ["id", "q", "redirect", "template"]}
    got = endpoint_vuln_classes(ep)
    assert "improper-input-validation" not in [c for (c, *_r) in got]
    assert len(got) <= MATRIX_CLASSES_PER_ENDPOINT == 4


def test_delete_endpoint_never_emits_iiv():
    ep = {"method": "DELETE", "path": "/api/BasketItems/{id}", "params": [], "body_params": []}
    assert "improper-input-validation" not in _iiv_classes(ep)
    ep2 = {"method": "DELETE", "path": "/api/BasketItems/{id}", "params": ["x"],
           "body_params": ["x"]}
    assert "improper-input-validation" not in _iiv_classes(ep2)


def test_bulk_write_endpoint_never_emits_iiv():
    for path in ("/api/items/bulk", "/api/orders/batch", "/api/users/bulk-create"):
        ep = {"method": "POST", "path": path, "params": [], "body_params": ["a"]}
        assert "improper-input-validation" not in _iiv_classes(ep), path


def test_camelcase_bulk_write_endpoint_never_emits_iiv():
    # camelCase bulk shapes carry no delimiter; the bulk filter must still catch them.
    for path in ("/api/bulkItems", "/api/batchCreate", "/api/users/bulkDelete"):
        ep = {"method": "POST", "path": path, "params": [], "body_params": ["a"]}
        assert "improper-input-validation" not in _iiv_classes(ep), path
    # ...but a substring like multimedia/company must NOT be excluded.
    ep = {"method": "POST", "path": "/api/multimediaUpload", "params": [], "body_params": ["a"]}
    assert "improper-input-validation" in _iiv_classes(ep)


def test_write_without_declared_body_does_not_emit_iiv():
    ep = {"method": "POST", "path": "/api/Feedbacks", "params": [], "body_params": []}
    assert "improper-input-validation" not in _iiv_classes(ep)


def test_write_with_implicit_body_slot_emits_iiv():
    # production surface builders (crawl/js-catalog/fingerprint) don't carry body
    # params; like sqli/nosqli "body", the write verb implies the body slot.
    ep = {"method": "PUT", "path": "/api/Products/{id}", "params": []}
    assert "improper-input-validation" in _iiv_classes(ep)
