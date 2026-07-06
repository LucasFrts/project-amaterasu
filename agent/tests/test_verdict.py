from amaterasu.agent.verdict import parse_verdict, proof_check
from amaterasu.agent.config import PROOF_REQUIRED


def test_parse_three_states():
    assert parse_verdict({"status": "killed", "kill_reason": "static SPA"})["status"] == "killed"
    assert parse_verdict({"status": "continue", "carry_forward": "next: try /admin"})["status"] == "continue"
    assert parse_verdict({"status": "confirmed", "vuln_class": "ssrf",
                          "request": "GET / HTTP/1.1\nHost: h",
                          "response": "HTTP/1.1 200\nroot:x:0:0"})["status"] == "confirmed"
    # a bare candidate list is not a verdict -> None (legacy path)
    assert parse_verdict([{"vuln_class": "xss"}]) is None


def test_proof_check_marker_present_absent_unknown():
    present = {"proof_note": "reflected token zz9", "response": "<b>zz9</b> ok"}
    absent = {"proof_note": "reflected token zz9", "response": "nothing here"}
    unknown = {"proof_note": "reflected token zz9", "response": ""}
    assert proof_check(present) is True
    assert proof_check(absent) is False
    assert proof_check(unknown) is None


def test_proof_required_is_pivot_priority():
    assert "sqli" in PROOF_REQUIRED and "rce" in PROOF_REQUIRED and "ssrf" in PROOF_REQUIRED
