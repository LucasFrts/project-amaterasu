from amaterasu.agent.provider import DEFAULT_ALLOWED
from amaterasu.agent.mcp.arsenal_mcp_server import EXPOSED, _mcp_name


def test_default_allowed_covers_every_exposed_tool():
    want = {f"mcp__arsenal__{_mcp_name(n)}" for n in EXPOSED}
    assert want <= set(DEFAULT_ALLOWED)         # incl. aggressive (permissive)


def test_cve_tools_allowlisted():
    want = {"mcp__cve__triage_cve", "mcp__cve__search_cves", "mcp__cve__lookup_cve"}
    assert want <= set(DEFAULT_ALLOWED)
