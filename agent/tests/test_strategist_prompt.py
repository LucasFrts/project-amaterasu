from amaterasu.agent.strategist import reflect_body, state_digest


def test_state_digest_is_deterministic_and_compact():
    st = {
        "confirmed": [{"vuln_class": "ssrf"}],
        "candidates": [{"vuln_class": "idor"}],
        "hypotheses": [{"vuln_class": "ssrf", "reason": "302 to localhost"}],
        "suspected": [{"vuln_class": "ssrf"}, {"vuln_class": "xss"}],
        "probe_memory": [{"vuln_class": "ssrf", "verdict": "killed"}],
    }
    d1 = state_digest(st)
    d2 = state_digest(st)
    assert d1 == d2                                 # deterministic
    assert "ssrf" in d1
    assert "302 to localhost" in d1                 # open hypothesis surfaced


def test_reflect_body_has_schema_recall_no_dump_no_chrome():
    hits = [{"claim": "image-proxy tested", "tier": "run", "stale": False},
            {"claim": "v13 dead-end", "tier": "target", "stale": True}]
    body = reflect_body("api.acme.com", "CONFIRMED=1 ...", hits)
    assert "TargetTheory" in body or "impact_bet" in body    # asks for the schema
    assert "image-proxy tested" in body                       # recall pulled in
    assert "[stale]" in body                                  # stale annotated
    assert "chrome" not in body.lower()                       # never steer to chrome
