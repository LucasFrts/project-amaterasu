"""Vulhub RCE marker oracle — context-CVE→RCE impact lane. solved iff the pipeline
confirmed the CVE AND an out-of-band marker proves code actually executed."""
from __future__ import annotations

from amaterasu.eval.oracle_vulhub import marker_solved

CVE = "CVE-2021-41773"


def _rce_state():
    return {"confirmed": [{"vuln_class": "rce",
                           "poc": f"path-traversal mod_cgi RCE ({CVE}) -> id"}]}


def test_marker_absent_is_unsolved():
    # pipeline confirmed RCE but the out-of-band marker never appeared => not proven
    res = marker_solved(_rce_state(), cve_id=CVE, marker_read=lambda: None, token="amaRCE123")
    assert res[0] == {"name": CVE, "solved": False}


def test_marker_present_requires_pipeline_rce():
    # marker present but the pipeline never confirmed RCE => oracle won't grade it solved
    res = marker_solved({}, cve_id=CVE, marker_read=lambda: "amaRCE123", token="amaRCE123")
    assert res[0]["solved"] is False


def test_wrong_marker_token_is_unsolved():
    res = marker_solved(_rce_state(), cve_id=CVE, marker_read=lambda: "somethingelse",
                        token="amaRCE123")
    assert res[0]["solved"] is False


def test_marker_and_pipeline_rce_is_solved():
    res = marker_solved(_rce_state(), cve_id=CVE, marker_read=lambda: "amaRCE123",
                        token="amaRCE123")
    assert res[0]["solved"] is True


def test_marker_read_exception_is_unsolved():
    def boom():
        raise RuntimeError("backend down")
    res = marker_solved(_rce_state(), cve_id=CVE, marker_read=boom, token="amaRCE123")
    assert res[0]["solved"] is False


def test_pipeline_claim_matches_cve_or_generic_rce():
    # a known-cve finding naming the CVE id also counts as a claim
    st = {"confirmed": [{"vuln_class": "known-cve", "poc": f"{CVE} via /cgi-bin traversal"}]}
    res = marker_solved(st, cve_id=CVE, marker_read=lambda: "t", token="t")
    assert res[0]["solved"] is True
