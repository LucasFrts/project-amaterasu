from amaterasu.agent.provider import DEFAULT_ALLOWED
from amaterasu.agent.mcp.arsenal_mcp_server import EXPOSED, _mcp_name


def test_default_allowed_covers_every_exposed_tool():
    want = {f"mcp__arsenal__{_mcp_name(n)}" for n in EXPOSED}
    assert want <= set(DEFAULT_ALLOWED)         # incl. aggressive (permissive)


def test_cve_tools_allowlisted():
    want = {"mcp__cve__triage_cve", "mcp__cve__search_cves", "mcp__cve__lookup_cve"}
    assert want <= set(DEFAULT_ALLOWED)


def test_probe_many_is_reachable_by_the_hunt_loop():
    """Registration alone (replay_mcp_server exposing probe_many) is not the same
    as reachability: the DeepSeek/hybrid bridge filters every tool call through
    DEFAULT_ALLOWED by its fully-qualified name (see
    agent.deepseek.mcp_bridge._tool_allowed), and that list is matched by exact
    name, not a 'mcp__replay__*' wildcard. Before this fix probe_many was absent
    and silently unreachable from both the DeepSeek and claude-code paths."""
    from amaterasu.agent.deepseek.mcp_bridge import _tool_allowed
    assert _tool_allowed("mcp__replay__probe_many", DEFAULT_ALLOWED) is True
