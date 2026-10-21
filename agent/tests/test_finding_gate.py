"""Deterministic finding dedup gate. A single underlying vulnerability was being
promoted to `confirmed` multiple times under sibling class labels for the SAME
endpoint (the 2026-07-16 eval: /ftp/package.json.bak reported twice as path-traversal;
/rest/admin/application-configuration as both auth-bypass and idors; /ftp/ as both
info-disclosure and security-misconfig). Each duplicate counts as a separate false
positive. The gate collapses findings whose (class-family, endpoint-path) signature
matches one already confirmed. Generic — no Juice-Shop / manifest coupling.
"""
from amaterasu.agent.finding_gate import (canonical_finding_class,
                                          finding_endpoint, finding_signature,
                                          is_duplicate_finding)


def test_canonical_class_normalizes_plural_and_underscores():
    assert canonical_finding_class("idors") == "idor"
    assert canonical_finding_class("auth_bypass") == "auth-bypass"
    assert canonical_finding_class("SQL-Injection") == "sqli"     # via vuln_catalog alias


def test_finding_endpoint_extracts_method_path_without_query():
    cand = {"poc": "GET /rest/products/search?q=test')) UNION SELECT 1 HTTP/1.1\nHost: h"}
    assert finding_endpoint(cand) == "/rest/products/search"
    cand2 = {"poc": "GET http://localhost:3000/ftp/package.json.bak%2500.md HTTP/1.1"}
    assert finding_endpoint(cand2) == "/ftp/package.json.bak%2500.md"


def test_sibling_classes_same_endpoint_share_a_signature():
    a = {"vuln_class": "auth-bypass",
         "poc": "GET /rest/admin/application-configuration HTTP/1.1"}
    b = {"vuln_class": "idors",
         "poc": "GET /rest/admin/application-configuration (no auth) -> 200"}
    # both are access-family on the same endpoint -> same signature
    assert finding_signature(a) == finding_signature(b)


def test_is_duplicate_collapses_same_endpoint_family():
    confirmed = [{"vuln_class": "info-disclosure", "poc": "GET http://localhost:3000/ftp/ lists dir"}]
    dup = {"vuln_class": "security-misconfig", "poc": "GET http://localhost:3000/ftp/ Accept: json"}
    assert is_duplicate_finding(dup, confirmed) is True


def test_distinct_endpoints_are_not_duplicates():
    confirmed = [{"vuln_class": "sqli", "poc": "GET /rest/products/search?q=1 HTTP/1.1"}]
    other = {"vuln_class": "sqli", "poc": "POST /rest/user/login body {..} HTTP/1.1"}
    assert is_duplicate_finding(other, confirmed) is False


def test_distinct_families_same_endpoint_not_duplicate():
    # a real second vuln class on the same endpoint is NOT collapsed
    confirmed = [{"vuln_class": "sqli", "poc": "POST /rest/user/login body sqli HTTP/1.1"}]
    csrf = {"vuln_class": "csrf", "poc": "POST /rest/user/login no csrf token HTTP/1.1"}
    assert is_duplicate_finding(csrf, confirmed) is False


# --- primitive layer (pre-validate, same technique on a sibling resource) ----

from amaterasu.agent.finding_gate import (_parent_path, detect_bypass_signature,  # noqa: E402
                                          find_primitive_match, primitive_signature)


def test_detect_bypass_signature_finds_null_byte_and_none_for_plain_get():
    assert detect_bypass_signature(
        {"poc": "GET /ftp/a.md.bak%2500.md HTTP/1.1"}) == "poison-null-byte"
    assert detect_bypass_signature(
        {"poc": "GET /ftp/a.md%00.jpg HTTP/1.1"}) == "poison-null-byte"
    assert detect_bypass_signature({"poc": "GET /foo HTTP/1.1"}) is None


def test_parent_path_drops_last_segment():
    assert _parent_path("/ftp/package.json.bak%2500.md") == "/ftp"
    assert _parent_path("/ftp") == ""


def test_primitive_signature_is_none_without_a_bypass_marker():
    assert primitive_signature({"vuln_class": "info-disclosure",
                                "poc": "GET /ftp/readme.md HTTP/1.1"}) is None


def test_primitive_match_collapses_sibling_files_under_same_parent():
    canon = {"vuln_class": "info-disclosure",
             "poc": "GET /ftp/package.json.bak%2500.md HTTP/1.1"}
    sibling = {"vuln_class": "info-disclosure",
               "poc": "GET /ftp/encrypt.pyc%2500.md HTTP/1.1"}
    assert find_primitive_match(sibling, [canon]) is canon


def test_primitive_match_does_not_collapse_distinct_endpoints_same_first_segment():
    confirmed = [{"vuln_class": "sqli",
                  "poc": "GET /rest/products/search?q=' union select 1 HTTP/1.1"}]
    other = {"vuln_class": "sqli",
             "poc": "POST /rest/user/login body ' union select 1 HTTP/1.1"}
    assert find_primitive_match(other, confirmed) is None


def test_primitive_match_does_not_cross_families_under_same_parent():
    confirmed = [{"vuln_class": "info-disclosure",
                  "poc": "GET /ftp/a%2500.md HTTP/1.1"}]
    csrf = {"vuln_class": "csrf", "poc": "GET /ftp/b%2500.md HTTP/1.1"}
    assert find_primitive_match(csrf, confirmed) is None


def test_no_marker_candidates_never_match_each_other():
    confirmed = [{"vuln_class": "idor", "poc": "GET /rest/users/1 HTTP/1.1"}]
    other = {"vuln_class": "idor", "poc": "GET /rest/users/2 HTTP/1.1"}
    assert find_primitive_match(other, confirmed) is None


from amaterasu.agent.finding_gate import probe_alive  # noqa: E402
from amaterasu.agent.scope_gate import ScopeGate  # noqa: E402

_GATE = ScopeGate(["x.test"])


def _send_fn_returning(status, body="", headers=None):
    def send_fn(method, url, headers_, body_):
        return {"status": status, "headers": headers or {}, "body": body}
    return send_fn


def test_probe_alive_true_for_2xx_with_real_body():
    cand = {"method": "GET", "url": "http://x.test/ftp/package.json.bak"}
    send_fn = _send_fn_returning(200, body="{\"name\": \"juice-shop\", \"version\": \"1.0.0\"}")
    assert probe_alive(cand, scope_gate=_GATE, send_fn=send_fn) is True


def test_probe_alive_false_for_200_but_empty_body():
    # the exact shape the review flagged: a catch-all/empty 200 must NOT fan out.
    cand = {"method": "GET", "url": "http://x.test/ftp/does-not-exist.bak"}
    send_fn = _send_fn_returning(200, body="")
    assert probe_alive(cand, scope_gate=_GATE, send_fn=send_fn) is False


def test_probe_alive_false_for_200_with_trivial_json_stub():
    cand = {"method": "GET", "url": "http://x.test/rest/admin/x"}
    send_fn = _send_fn_returning(200, body="{}")
    assert probe_alive(cand, scope_gate=_GATE, send_fn=send_fn) is False


def test_probe_alive_true_for_3xx_with_nontrivial_body():
    cand = {"method": "GET", "url": "http://x.test/ftp/"}
    send_fn = _send_fn_returning(302, body="x" * 64)
    assert probe_alive(cand, scope_gate=_GATE, send_fn=send_fn) is True


def test_probe_alive_false_for_3xx_with_empty_redirect_stub():
    cand = {"method": "GET", "url": "http://x.test/ftp/"}
    send_fn = _send_fn_returning(302, body="")
    assert probe_alive(cand, scope_gate=_GATE, send_fn=send_fn) is False


def test_probe_alive_head_uses_content_length_header():
    cand = {"method": "HEAD", "url": "http://x.test/ftp/package.json.bak"}
    send_fn = _send_fn_returning(200, body="", headers={"Content-Length": "512"})
    assert probe_alive(cand, scope_gate=_GATE, send_fn=send_fn) is True


def test_probe_alive_head_false_without_content_length():
    cand = {"method": "HEAD", "url": "http://x.test/ftp/does-not-exist.bak"}
    send_fn = _send_fn_returning(200, body="")
    assert probe_alive(cand, scope_gate=_GATE, send_fn=send_fn) is False
