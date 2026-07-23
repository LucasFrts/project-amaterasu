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
