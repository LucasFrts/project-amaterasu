import json
from amaterasu.agent.cve_match import _version_in_range, match_cves


def _write_index(tmp_path, entries):
    p = tmp_path / "_index.json"
    p.write_text(json.dumps({e["cve_id"]: e for e in entries}))
    return p


_DBGATE = {"cve_id": "CVE-2026-48017", "product": "DbGate", "vendor": "DbGate",
           "version_range": "<=7.1.8", "severity": "HIGH", "cvss": 8.8,
           "impact_vector": "RCE", "exploit_links": ["https://poc.example/dbgate"]}


def _fp(versions=None, tech=None, frameworks=None):
    return {"server": {"versions": versions or {}, "tech": tech or [],
                       "webserver": ""},
            "client": {"frameworks": frameworks or []}}


def test_confirmed_version_tier(tmp_path):
    idx = _write_index(tmp_path, [_DBGATE])
    out = match_cves(_fp(versions={"dbgate": "7.1.8"}), index_path=idx)
    assert len(out) == 1
    c = out[0]
    assert c["tier"] == "confirmed-version" and c["confidence"] == 0.9
    assert c["cve_id"] == "CVE-2026-48017"
    assert c["exploit_links"] == ["https://poc.example/dbgate"]


def test_version_out_of_range_drops(tmp_path):
    idx = _write_index(tmp_path, [_DBGATE])
    out = match_cves(_fp(versions={"dbgate": "9.0.0"}), index_path=idx)
    assert out == []


def test_possible_tier_when_no_version_range(tmp_path):
    entry = {**_DBGATE, "version_range": None}
    idx = _write_index(tmp_path, [entry])
    out = match_cves(_fp(versions={"dbgate": "7.1.8"}), index_path=idx)
    assert len(out) == 1 and out[0]["tier"] == "possible"
    assert out[0]["confidence"] == 0.4


def test_possible_tier_when_no_fp_version(tmp_path):
    idx = _write_index(tmp_path, [_DBGATE])
    out = match_cves(_fp(tech=["DbGate"]), index_path=idx)  # tech, no version
    assert len(out) == 1 and out[0]["tier"] == "possible"


def test_junk_product_never_matches(tmp_path):
    junk = {**_DBGATE, "product": "HTTP", "vendor": "HTTP"}
    idx = _write_index(tmp_path, [junk])
    out = match_cves(_fp(tech=["http"], versions={"http": "1.1"}), index_path=idx)
    assert out == []


def test_word_boundary_no_substring_match(tmp_path):
    mongo = {**_DBGATE, "product": "MongoDB", "vendor": "MongoDB"}
    idx = _write_index(tmp_path, [mongo])
    out = match_cves(_fp(tech=["go"], versions={"go": "1.2"}), index_path=idx)
    assert out == []


def test_missing_index_returns_empty():
    assert match_cves(_fp(versions={"dbgate": "7.1.8"}),
                      index_path="/nonexistent/xyz/_index.json") == []


def test_ranking_confirmed_before_possible_then_cvss(tmp_path):
    high_possible = {"cve_id": "CVE-A", "product": "Zabbix", "vendor": "Zabbix",
                     "version_range": None, "severity": "CRITICAL", "cvss": 9.9,
                     "impact_vector": "RCE", "exploit_links": []}
    low_confirmed = {"cve_id": "CVE-B", "product": "DbGate", "vendor": "DbGate",
                     "version_range": "<=7.1.8", "severity": "HIGH", "cvss": 7.0,
                     "impact_vector": "RCE", "exploit_links": []}
    idx = _write_index(tmp_path, [high_possible, low_confirmed])
    out = match_cves(_fp(versions={"dbgate": "7.1.8", "zabbix": "6.0"}), index_path=idx)
    assert [c["cve_id"] for c in out] == ["CVE-B", "CVE-A"]  # confirmed tier first


def test_less_than_in_and_out():
    assert _version_in_range("2.0.1", "<2.0.13") is True
    assert _version_in_range("2.0.20", "<2.0.13") is False


def test_less_equal_boundary():
    assert _version_in_range("7.1.8", "<=7.1.8") is True
    assert _version_in_range("9.0.0", "<=7.1.8") is False


def test_compound_range():
    assert _version_in_range("1.5", ">=1.0,<2.0") is True
    assert _version_in_range("2.5", ">=1.0,<2.0") is False


def test_bare_version_is_exact():
    assert _version_in_range("3.2", "3.2") is True
    assert _version_in_range("3.3", "3.2") is False


def test_empty_inputs_false():
    assert _version_in_range("1.0", "") is False
    assert _version_in_range("", "<2.0") is False


def test_unparseable_is_false_not_crash():
    assert _version_in_range("abc", "<2.0") is False
    assert _version_in_range("1.0", "garbage~~") is False


def test_or_branches_same_direction():
    # Three all-upper clauses: OR semantics — any single branch satisfied counts
    assert _version_in_range("8.2.5", "<8.1.34,<8.2.30,<8.3.29") is True
    assert _version_in_range("8.3.40", "<8.1.34,<8.2.30,<8.3.29") is False


def test_single_interval_still_and():
    # Mixed directions (>=lower + <upper) → AND; guards against OR bleeding in
    assert _version_in_range("1.5", ">=1.0,<2.0") is True
    assert _version_in_range("2.5", ">=1.0,<2.0") is False


def test_generic_token_does_not_match_multiword_product(tmp_path):
    nginx_ui = {**_DBGATE, "cve_id": "CVE-X-001", "product": "Nginx UI",
                "vendor": "Nginx UI", "version_range": "<=2.3.5"}
    idx = _write_index(tmp_path, [nginx_ui])
    out = match_cves(_fp(versions={"nginx": "1.24.0"}), index_path=idx)
    assert out == []


def test_exact_product_still_matches(tmp_path):
    idx = _write_index(tmp_path, [_DBGATE])
    out = match_cves(_fp(versions={"dbgate": "7.1.8"}), index_path=idx)
    assert len(out) == 1 and out[0]["tier"] == "confirmed-version"


def test_fp_products_public_wrapper_matches_private():
    from amaterasu.agent.cve_match import fp_products, _fp_products
    fp = {"server": {"versions": {"nginx": "1.18.0"}, "tech": [], "webserver": ""},
          "client": {"frameworks": []}}
    assert fp_products(fp) == _fp_products(fp)
    assert fp_products(fp) == [("nginx", "1.18.0")]


def test_fp_products_filters_junk_tokens():
    from amaterasu.agent.cve_match import fp_products

    junk_fp = {"server": {"versions": {}, "tech": ["server"], "webserver": ""},
               "client": {"frameworks": []}}
    assert fp_products(junk_fp) == []

    real_fp = {"server": {"versions": {}, "tech": ["nginx"], "webserver": ""},
               "client": {"frameworks": []}}
    assert fp_products(real_fp) == [("nginx", None)]


def test_fp_products_descends_nested_js_libs_version_map():
    """A real fingerprint nests JS-library versions one level down under
    ``versions['js_libs']`` (e.g. {'js_libs': {'jquery': '2.2.4'}}). The flat
    top-level iteration used to yield ('js_libs', "{'jquery': '2.2.4'}") — garbage
    that matches no CVE — hiding every JS-lib version from cve_match. The matcher
    must descend into a nested dict value and emit the real (lib, version) pairs."""
    from amaterasu.agent.cve_match import fp_products
    fp = {"server": {"versions": {"js_libs": {"jquery": "2.2.4", "lodash": "4.17.4"}},
                     "tech": [], "webserver": ""},
          "client": {"frameworks": []}}
    pairs = fp_products(fp)
    assert ("jquery", "2.2.4") in pairs
    assert ("lodash", "4.17.4") in pairs
    assert not any(p == "js_libs" for p, _ in pairs)  # parent key never a product


def test_fp_products_nested_and_flat_versions_coexist():
    from amaterasu.agent.cve_match import fp_products
    fp = {"server": {"versions": {"nginx": "1.18.0",
                                  "js_libs": {"jquery": "2.2.4"}},
                     "tech": [], "webserver": ""},
          "client": {"frameworks": []}}
    pairs = fp_products(fp)
    assert ("nginx", "1.18.0") in pairs
    assert ("jquery", "2.2.4") in pairs


def test_end_to_end_fingerprint_to_triage_cve_block(tmp_path):
    """fingerprint -> match_cves -> _format_cve_leads -> triage prompt block."""
    from amaterasu.agent.orchestrator import _format_cve_leads
    from amaterasu.agent.triage import run_triage
    from amaterasu.agent.provider import FakeProvider

    idx = _write_index(tmp_path, [_DBGATE])
    fp = {"server": {"versions": {"dbgate": "7.1.8"}, "tech": ["DbGate"],
                     "webserver": ""},
          "client": {"frameworks": []}, "js": {"endpoints": []}}
    cves = match_cves(fp, index_path=idx)
    block = _format_cve_leads(cves)
    assert "CVE-2026-48017" in block

    prov = FakeProvider(['[]'])
    run_triage("db.t.com", fp, in_scope=["*.t.com"], provider=prov, cve_leads=block)
    assert "KNOWN-STACK CVEs" in prov.calls[0]
    assert "CVE-2026-48017" in prov.calls[0]
    assert "PoC: https://poc.example/dbgate" in prov.calls[0]
