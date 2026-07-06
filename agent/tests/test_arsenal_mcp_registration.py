import amaterasu.agent.mcp.arsenal_mcp_server as srv


def test_all_curated_tools_registered_incl_aggressive():
    names = set(srv.registered_tool_names())
    assert "arsenal_nuclei" in names
    assert "arsenal_response_differ" in names       # dash -> underscore
    assert "arsenal_sqlmap" in names                # aggressive is ON by default


def test_aggressive_tool_advertises_justification_param():
    import asyncio
    tools = {t.name: t for t in asyncio.run(srv.mcp.list_tools())}
    schema = tools["arsenal_sqlmap"].inputSchema
    assert "justification" in schema.get("properties", {})
    assert "justification" in schema.get("required", [])
