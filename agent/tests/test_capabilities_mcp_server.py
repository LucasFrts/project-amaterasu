import json
from pathlib import Path

import amaterasu.agent.mcp.capabilities_mcp_server as srv


def test_list_capabilities_tool_returns_json_serializable_dicts():
    caps = srv.list_capabilities()
    assert caps
    assert all(isinstance(c, dict) for c in caps)
    # round-trip through json to prove it's actually JSON-serializable
    json.dumps(caps)
    sample = caps[0]
    assert set(sample.keys()) == {
        "id", "kind", "category", "vuln_class", "description", "required_args"}


def test_list_capabilities_tool_filters_by_kind():
    only_skills = srv.list_capabilities(kind="skill")
    assert only_skills
    assert all(c["kind"] == "skill" for c in only_skills)


def test_invoke_capability_tool_skill_returns_real_content():
    result = srv.invoke_capability("account-takeover", "unused", ["*.t.com"])
    assert "ATO" in result["content"] or "account takeover" in result["content"].lower()


def test_invoke_capability_tool_unknown_id_raises():
    import pytest
    with pytest.raises(ValueError):
        srv.invoke_capability("not-a-real-capability", "x", ["*.x.com"])


def test_registry_has_capabilities_server():
    reg = json.loads(
        (Path(__file__).resolve().parents[1] / "mcp" / "amaterasu-mcp.json").read_text())
    assert "capabilities" in reg["mcpServers"]
    assert reg["mcpServers"]["capabilities"]["args"][-1].endswith("capabilities_mcp_server")
