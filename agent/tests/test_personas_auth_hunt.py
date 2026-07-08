from amaterasu.agent.personas import build_context


def test_auth_hunt_inlines_idor_replay_skill():
    ctx = build_context("auth_hunt", "idor")
    assert "AGENT PERSONA (auth_hunt)" in ctx
    # the replay MCP-tool skill is always taught in the authed loop
    assert "replay(" in ctx or "replay_race" in ctx


def test_auth_hunt_also_inlines_vuln_class_skill():
    ctx = build_context("auth_hunt", "idor")
    assert "IDOR" in ctx or "idor" in ctx
