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


# --- Problem 1: an auth-bypass and its injection-powered compound twin ----------

def test_auth_bypass_compound_folds_to_head_class():
    # "auth-bypass-sqli" means "an auth bypass POWERED BY sqli" — one vuln. Its
    # leading (head) canonical class is the real class, so it folds to "auth-bypass".
    assert canonical_finding_class("auth-bypass-sqli") == "auth-bypass"
    # a bare "sqli-blind" style compound folds to its head too (generic).
    assert canonical_finding_class("sqli-blind") == "sqli"


def test_auth_bypass_compound_dedups_with_auth_bypass_same_endpoint():
    # the SAME login SQLi promoted twice under different labels must collapse to one.
    confirmed = [{"vuln_class": "auth-bypass",
                  "poc": "POST /rest/user/login body ' or 1=1-- -> admin session"}]
    twin = {"vuln_class": "auth-bypass-sqli",
            "poc": "POST /rest/user/login body ' or 1=1-- -> auth bypass"}
    assert is_duplicate_finding(twin, confirmed) is True


def test_guard_separate_data_sqli_on_login_still_promotes():
    # a genuinely DIFFERENT vuln class on the same endpoint survives (injection vs
    # access family) — the compound fix must not over-merge.
    confirmed = [{"vuln_class": "auth-bypass",
                  "poc": "POST /rest/user/login body ' or 1=1-- bypass"}]
    data_sqli = {"vuln_class": "sqli",
                 "poc": "POST /rest/user/login body ' UNION SELECT password-- exfil"}
    assert is_duplicate_finding(data_sqli, confirmed) is False


# --- Problem 2: file/dir exposure clustering under a shared parent directory -----

def test_exposure_file_clusters_even_without_a_bypass_marker():
    # NEW: a disclosure-family plain file read participates in primitive matching,
    # keyed on the directory it lives under (no bypass technique required).
    assert primitive_signature({"vuln_class": "sensitive-data-exposure",
                                "poc": "GET /ftp/incident-support.kdbx HTTP/1.1"}) == (
        "disclosure", "dir-exposure", "/ftp")


def test_primitive_signature_none_for_nonexposure_without_bypass_marker():
    # a NON-disclosure class with no bypass technique still never participates.
    assert primitive_signature({"vuln_class": "idor",
                                "poc": "GET /rest/users/1 HTTP/1.1"}) is None


def test_directory_listing_and_its_files_share_a_cluster_signature():
    dl = {"vuln_class": "directory-listing", "poc": "GET http://localhost:3000/ftp/ HTTP/1.1"}
    f = {"vuln_class": "sensitive-data-exposure", "poc": "GET http://localhost:3000/ftp/x.kdbx HTTP/1.1"}
    assert primitive_signature(dl) == primitive_signature(f)
    assert primitive_signature(dl)[1] == "dir-exposure"


def test_exposure_files_cluster_under_the_directory_listing_anchor():
    dl = {"vuln_class": "directory-listing", "poc": "GET http://localhost:3000/ftp/ HTTP/1.1"}
    f1 = {"vuln_class": "sensitive-data-exposure",
          "poc": "GET http://localhost:3000/ftp/acquisitions.md HTTP/1.1"}
    f2 = {"vuln_class": "sensitive-data-exposure",
          "poc": "GET http://localhost:3000/ftp/incident-support.kdbx HTTP/1.1"}
    # the dir listing is the anchor; both file reads fan out onto it
    assert find_primitive_match(f1, [dl]) is dl
    assert find_primitive_match(f2, [dl]) is dl
    # file-to-file also clusters under the same parent
    assert find_primitive_match(f2, [f1]) is f1


def test_null_byte_bypass_file_stays_separate_from_plain_exposure_cluster():
    dl = {"vuln_class": "directory-listing", "poc": "GET http://localhost:3000/ftp/ HTTP/1.1"}
    plain = {"vuln_class": "sensitive-data-exposure",
             "poc": "GET http://localhost:3000/ftp/acquisitions.md HTTP/1.1"}
    nullbyte = {"vuln_class": "sensitive-data-exposure",
                "poc": "GET http://localhost:3000/ftp/coupons_2013.md.bak%2500.pdf HTTP/1.1"}
    # the %2500 null-byte read is a DIFFERENT technique -> not in the plain cluster
    assert find_primitive_match(nullbyte, [dl, plain]) is None


def test_exposure_cluster_does_not_cross_parent_directories():
    a = {"vuln_class": "sensitive-data-exposure", "poc": "GET /ftp/a.md HTTP/1.1"}
    b = {"vuln_class": "sensitive-data-exposure", "poc": "GET /backup/b.md HTTP/1.1"}
    assert find_primitive_match(b, [a]) is None


def test_exposure_cluster_is_disclosure_family_only():
    # sibling injection findings under the same dir must NOT cluster as exposure
    a = {"vuln_class": "sqli", "poc": "GET /api/x HTTP/1.1"}
    b = {"vuln_class": "sqli", "poc": "GET /api/y HTTP/1.1"}
    assert find_primitive_match(b, [a]) is None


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
    # a NON-disclosure class with no bypass technique never participates. (A
    # disclosure-family file read DOES now cluster by its parent dir even without a
    # bypass marker — see test_exposure_file_clusters_even_without_a_bypass_marker.)
    assert primitive_signature({"vuln_class": "business-logic",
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
