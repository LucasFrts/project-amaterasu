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
