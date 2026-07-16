from amaterasu.agent import personas as p


def test_hunt_context_injects_xss_tool_playbooks():
    ctx = p.build_context("hunt", "xss")
    assert "# TOOL PLAYBOOKS" in ctx
    assert "dalfox" in ctx and "chrome" in ctx
    assert "### INVOKE" in ctx


def test_hunt_context_root_class_none_has_no_playbooks():
    ctx = p.build_context("hunt", None)
    assert "# TOOL PLAYBOOKS" not in ctx


def test_triage_role_never_injects_playbooks():
    ctx = p.build_context("triage", "xss")
    assert "# TOOL PLAYBOOKS" not in ctx


def test_auth_hunt_injects_auth_tool_playbooks():
    ctx = p.build_context("auth_hunt", "auth-bypass")
    assert "# TOOL PLAYBOOKS" in ctx
    assert "byp4xx" in ctx or "jwt_tool" in ctx
