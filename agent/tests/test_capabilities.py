from amaterasu.agent.capabilities import Capability, _load_arsenal_capabilities, _load_skill_capabilities


def test_load_arsenal_capabilities_matches_tools_yaml_count():
    from amaterasu.arsenal.registry import load_registry
    real_tools = load_registry()
    caps = _load_arsenal_capabilities()
    assert len(caps) == len(real_tools)
    assert all(isinstance(c, Capability) for c in caps)
    assert all(c.kind == "arsenal_tool" for c in caps)


def test_load_arsenal_capabilities_shape_for_a_known_tool():
    caps = {c.id: c for c in _load_arsenal_capabilities()}
    httpx = caps["httpx"]
    assert httpx.category == "probe"
    assert httpx.description == "On a subdomain/URL list from recon, to find which hosts are live HTTP(S) and grab title, tech stack, and status code in one pass."
    assert httpx.required_args == ["target"]


def test_load_arsenal_capabilities_exploit_tool_requires_confirm_arg():
    caps = {c.id: c for c in _load_arsenal_capabilities()}
    sqlmap = caps["sqlmap"]
    assert "confirm" in sqlmap.required_args


def test_load_skill_capabilities_finds_account_takeover():
    caps = {c.id: c for c in _load_skill_capabilities()}
    ato = caps["account-takeover"]
    assert ato.kind == "skill"
    assert ato.category == "auth"
    assert ato.vuln_class == "account-takeover"
    assert "9 distinct paths to ATO" in ato.description


def test_load_skill_capabilities_covers_every_skill_dir():
    from pathlib import Path
    from amaterasu.agent.config import SKILLS_DIR
    skill_dirs = [p for p in SKILLS_DIR.iterdir()
                 if p.is_dir() and (p / "SKILL.md").exists()]
    caps = _load_skill_capabilities()
    assert len(caps) == len(skill_dirs)


def test_load_persona_capabilities_covers_every_role_file():
    from amaterasu.agent.capabilities import _load_persona_capabilities
    from amaterasu.agent.config import ROLES_DIR
    role_files = list(ROLES_DIR.glob("*.md"))
    caps = _load_persona_capabilities()
    assert len(caps) == len(role_files)
    assert all(c.kind == "persona" for c in caps)


def test_load_persona_capabilities_hunt_persona_present():
    from amaterasu.agent.capabilities import _load_persona_capabilities
    ids = {c.id for c in _load_persona_capabilities()}
    assert "hunt" in ids
    assert "auth_hunt" in ids


def test_load_pipeline_capability_is_a_single_full_hunt_entry():
    from amaterasu.agent.capabilities import _load_pipeline_capability
    caps = _load_pipeline_capability()
    assert len(caps) == 1
    assert caps[0].id == "full_hunt"
    assert caps[0].kind == "pipeline"
    assert caps[0].required_args == ["target", "in_scope"]


def test_list_capabilities_concatenates_all_four_kinds():
    from amaterasu.agent.capabilities import list_capabilities
    kinds = {c.kind for c in list_capabilities()}
    assert kinds == {"arsenal_tool", "skill", "persona", "pipeline"}


def test_list_capabilities_filters_by_kind():
    from amaterasu.agent.capabilities import list_capabilities
    only_skills = list_capabilities(kind="skill")
    assert only_skills and all(c.kind == "skill" for c in only_skills)


def test_invoke_capability_unknown_id_raises():
    from amaterasu.agent.capabilities import invoke_capability
    import pytest
    with pytest.raises(ValueError):
        invoke_capability("not-a-real-capability", target="x", in_scope=["*.x.com"])


def test_invoke_capability_requires_in_scope_keyword():
    from amaterasu.agent.capabilities import invoke_capability
    import pytest
    with pytest.raises(TypeError):
        invoke_capability("httpx", target="x")   # in_scope omitted


def test_invoke_capability_arsenal_tool_routes_through_run_tool(monkeypatch, tmp_path):
    calls = []
    def fake_run_tool(tool_name, target, extra_args=(), scope_file=None, confirm=False, **kw):
        calls.append((tool_name, target, scope_file))
        class _Res:
            ran, scope_ok, exit_code = True, True, 0
            stdout, stderr = "fake output", ""
        return _Res()
    monkeypatch.setattr("amaterasu.arsenal.runner.run_tool", fake_run_tool)
    from amaterasu.agent.capabilities import invoke_capability
    result = invoke_capability("httpx", target="api.t.com", in_scope=["*.t.com"])
    assert calls[0][0] == "httpx"
    assert calls[0][1] == "api.t.com"
    # scope_file must be a real path invoke_capability wrote in_scope into
    from pathlib import Path
    written = Path(calls[0][2]).read_text()
    assert "*.t.com" in written


def test_invoke_capability_skill_returns_content_no_target_call(monkeypatch):
    from amaterasu.agent.capabilities import invoke_capability
    result = invoke_capability("account-takeover", target="unused",
                               in_scope=["*.t.com"])
    assert "ATO" in result["content"] or "account takeover" in result["content"].lower()


def test_invoke_capability_persona_routes_through_run_agent(monkeypatch):
    calls = []
    def fake_run_agent(role, body, in_scope, *, provider, **kw):
        calls.append((role, in_scope, provider))
        return {"raw": "fake hunt result"}
    monkeypatch.setattr("amaterasu.agent.dispatch.run_agent", fake_run_agent)
    from amaterasu.agent.capabilities import invoke_capability
    result = invoke_capability("hunt", target="api.t.com", in_scope=["*.t.com"],
                               provider="fake-provider-sentinel")
    assert calls[0][0] == "hunt"
    assert calls[0][1] == ["*.t.com"]
    assert calls[0][2] == "fake-provider-sentinel"
