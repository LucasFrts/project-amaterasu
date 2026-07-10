from amaterasu.agent import orchestrator


def test_auth_body_renders_briefing_and_pull_no_new_chrome():
    item = {"host": "h", "vuln_class": "idor", "url": "https://h/x", "param": "id", "case": "authed"}
    body = orchestrator._auth_hunt_body(item, ["alice", "bob"],
                                        briefing="BRIEFING (from the Strategist): focus idor\n")
    assert "BRIEFING (from the Strategist): focus idor" in body
    assert "mcp__memory__recall" in body           # pull directive present (parity)
    assert "mcp__rag__rag_search" in body


def test_auth_body_empty_briefing_still_has_pull():
    item = {"host": "h", "vuln_class": "idor", "url": "https://h/x", "param": "id"}
    a = orchestrator._auth_hunt_body(item, ["alice"])
    assert "mcp__memory__recall" in a
    # empty briefing adds no leading BRIEFING line
    assert not a.startswith("BRIEFING")
