from amaterasu.agent import evidence

REQ_IN = "GET /api?url=http://169.254.169.254/ HTTP/1.1\nHost: t.example.com\n\n"
REQ_OUT = "GET / HTTP/1.1\nHost: evil.example.org\n\n"


def in_scope(host):
    return host == "t.example.com"


def test_request_host_from_host_header():
    assert evidence.request_host({"request": REQ_IN}) == "t.example.com"


def test_request_host_malformed_returns_none():
    assert evidence.request_host({"request": "garbage"}) is None


def test_has_probe_evidence():
    assert evidence.has_probe_evidence({"request": REQ_IN, "response": "HTTP/1.1 200"})
    assert not evidence.has_probe_evidence({"request": REQ_IN, "response": ""})
    assert not evidence.has_probe_evidence({"response": "HTTP/1.1 200"})


def test_gate_no_probe_demotes():
    g = evidence.gate({"vuln_class": "ssrf"}, in_scope)
    assert g == {"verdict": "hypothesis", "evidence_source": "none", "reason": "no_probe"}


def test_gate_out_of_scope_probe_demotes():
    g = evidence.gate({"request": REQ_OUT, "response": "HTTP/1.1 200"}, in_scope)
    assert g["verdict"] == "hypothesis"
    assert g["reason"] == "out_of_scope_probe"


def test_gate_self_report_accepted_when_no_proof_check():
    g = evidence.gate({"request": REQ_IN, "response": "HTTP/1.1 200"}, in_scope)
    assert g == {"verdict": "candidate", "evidence_source": "self", "reason": ""}


def test_proof_check_pass_promotes_with_source():
    cand = {"vuln_class": "ssrf", "request": REQ_IN, "response": "root:x:0:0",
            "proof_note": "response contains `root:x:0:0`"}
    out = evidence.gate(cand, in_scope, proof_check=lambda c: True)
    assert out["verdict"] == "candidate" and out["evidence_source"] == "proof"


def test_proof_check_fail_demotes():
    cand = {"vuln_class": "ssrf", "request": REQ_IN, "response": "nope",
            "proof_note": "response contains `root:x:0:0`"}
    out = evidence.gate(cand, in_scope, proof_check=lambda c: False)
    assert out["verdict"] == "hypothesis" and out["reason"] == "unverified_vs_proof"


def test_proof_check_unknown_accepts_self_report():
    cand = {"vuln_class": "ssrf", "request": REQ_IN, "response": "x", "proof_note": ""}
    out = evidence.gate(cand, in_scope, proof_check=lambda c: None)
    assert out["verdict"] == "candidate" and out["evidence_source"] == "self"


def test_no_probe_still_hypothesis():
    assert evidence.gate({"vuln_class": "ssrf"}, in_scope)["reason"] == "no_probe"


def test_proof_check_raises_falls_to_self():
    def boom(c):
        raise RuntimeError("proof check down")
    g = evidence.gate({"request": REQ_IN, "response": "HTTP/1.1 200"}, in_scope,
                      proof_check=boom)
    assert g["verdict"] == "candidate" and g["evidence_source"] == "self"


def test_arsenal_evidence_source_tagged():
    cand = {"vuln_class": "ssrf", "request": REQ_IN,
            "response": "callback zz9 received from 10.0.0.5",
            "proof_note": "interactsh callback `zz9`",
            "evidence_tool": "interactsh-client"}
    out = evidence.gate(cand, in_scope, proof_check=lambda c: True)
    assert out["verdict"] == "candidate"
    assert out["evidence_source"] == "arsenal:interactsh-client"


def test_no_evidence_tool_keeps_existing_source():
    cand = {"vuln_class": "ssrf", "request": REQ_IN, "response": "root:x:0:0",
            "proof_note": "`root:x:0:0`"}
    out = evidence.gate(cand, in_scope, proof_check=lambda c: True)
    assert out["evidence_source"] == "proof"      # unchanged


def test_is_waf_block_response_detects_known_signatures():
    assert evidence.is_waf_block_response("403 blocked by Cloudflare") is True
    assert evidence.is_waf_block_response("Request blocked by the administrator") is True
    assert evidence.is_waf_block_response("waf-block: envoy WAF") is True


def test_is_waf_block_response_false_for_app_level_denial():
    assert evidence.is_waf_block_response("403 Forbidden - insufficient role") is False
    assert evidence.is_waf_block_response("200 OK") is False
    assert evidence.is_waf_block_response("") is False
    assert evidence.is_waf_block_response(None) is False


def test_is_waf_block_response_false_for_cf_beacon_in_a_real_origin_error_page():
    # F3: Cloudflare auto-injects its own name into ordinary origin HTML (the
    # analytics beacon / email-decode script), so a bare vendor-name match
    # erased the ORIGIN's real 403/404/5xx page. A mere mention of the
    # vendor's hostname, with no block-specific phrase, must not match.
    body = ("You do not have permission to view this resource. Reference: 7f3a. "
            '<script defer src="https://static.cloudflareinsights.com/beacon.min.js">'
            "</script>")
    assert evidence.is_waf_block_response(body) is False


def test_is_waf_block_response_true_for_genuine_cloudflare_challenge_page():
    body = ("Attention Required! | Cloudflare — Ray ID: 7f3a123456 — blocked "
            "while checking your browser before accessing the website. cf_chl_opt")
    assert evidence.is_waf_block_response(body) is True
