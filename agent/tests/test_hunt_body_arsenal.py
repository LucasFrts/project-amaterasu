from amaterasu.agent.orchestrator import _hunt_body


def test_hunt_body_mentions_arsenal_tools():
    body = _hunt_body({"url": "https://h/", "host": "h", "param": "",
                       "vuln_class": "ssrf", "seed": None, "case": "suspected"}, [])
    assert "mcp__arsenal__" in body
    assert "response" in body and "proof_note" in body
