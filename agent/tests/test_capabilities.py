from amaterasu.agent.capabilities import Capability, _load_arsenal_capabilities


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
