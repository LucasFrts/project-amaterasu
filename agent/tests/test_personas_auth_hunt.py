from amaterasu.agent.personas import build_context


def test_auth_hunt_inlines_idor_replay_skill():
    ctx = build_context("auth_hunt", "idor")
    assert "AGENT PERSONA (auth_hunt)" in ctx
    # the replay MCP-tool skill is always taught in the authed loop
    assert "# SKILL: idor-replay" in ctx


def test_auth_hunt_also_inlines_vuln_class_skill():
    ctx = build_context("auth_hunt", "idor")
    assert "# SKILL: idor-hunting" in ctx


def test_auth_hunt_idor_replay_always_inlined_without_vuln_class():
    ctx = build_context("auth_hunt", None)
    assert "# SKILL: idor-replay" in ctx
    assert "# SKILL: idor-hunting" not in ctx
