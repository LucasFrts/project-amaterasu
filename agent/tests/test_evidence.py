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


def test_gate_self_report_accepted_when_no_burp():
    g = evidence.gate({"request": REQ_IN, "response": "HTTP/1.1 200"}, in_scope)
    assert g == {"verdict": "candidate", "evidence_source": "self", "reason": ""}


def test_gate_burp_match():
    g = evidence.gate({"request": REQ_IN, "response": "HTTP/1.1 200"}, in_scope,
                      burp_verify=lambda r: True)
    assert g["verdict"] == "candidate" and g["evidence_source"] == "burp"


def test_gate_burp_no_match_demotes():
    g = evidence.gate({"request": REQ_IN, "response": "HTTP/1.1 200"}, in_scope,
                      burp_verify=lambda r: False)
    assert g["verdict"] == "hypothesis" and g["reason"] == "unverified_vs_burp"


def test_gate_burp_down_falls_to_self():
    g = evidence.gate({"request": REQ_IN, "response": "HTTP/1.1 200"}, in_scope,
                      burp_verify=lambda r: None)
    assert g["verdict"] == "candidate" and g["evidence_source"] == "self"


def test_gate_burp_raises_falls_to_self():
    def boom(r):
        raise RuntimeError("burp down")
    g = evidence.gate({"request": REQ_IN, "response": "HTTP/1.1 200"}, in_scope,
                      burp_verify=boom)
    assert g["verdict"] == "candidate" and g["evidence_source"] == "self"
