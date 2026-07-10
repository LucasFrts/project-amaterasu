from amaterasu.agent.orchestrator import _validate_body


def test_validate_body_no_impact_is_unchanged():
    cand = {"vuln_class": "idor", "url": "https://h.t/x"}
    out = _validate_body(cand)
    assert "DETERMINISTIC REPLAY" not in out
    assert "7-Question Gate" in out


def test_validate_body_injects_positive_verdict():
    cand = {"vuln_class": "idor", "url": "https://h.t/x"}
    impact = {"ran": True,
              "verdicts": [{"vuln_class": "idor", "confidence": "high",
                            "why": "cross==owner body"}],
              "top": {"vuln_class": "idor", "confidence": "high",
                      "why": "cross==owner body"},
              "identities_used": {"owner": "alice", "other": "bob"},
              "bet_claim": "cross-user read", "refused": None}
    out = _validate_body(cand, impact=impact)
    assert "DETERMINISTIC REPLAY" in out
    assert "idor" in out and "high" in out
    assert "owner=alice" in out and "cross=bob" in out
    assert "cross-user read" in out
    assert "REJECT" in out  # instruction that a null diff is grounds to reject


def test_validate_body_injects_empty_verdict_as_reject_signal():
    cand = {"vuln_class": "idor", "url": "https://h.t/x"}
    impact = {"ran": True, "verdicts": [], "top": None,
              "identities_used": {"owner": "alice", "other": "bob"},
              "bet_claim": "cross-user read", "refused": None}
    out = _validate_body(cand, impact=impact)
    assert "DETERMINISTIC REPLAY" in out
    assert "no unauthorized access observed" in out.lower()
