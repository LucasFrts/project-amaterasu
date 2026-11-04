import json
from pathlib import Path

BUNDLE = Path(__file__).resolve().parents[1] / "mcp" / "amaterasu-mcp.json"


def test_bundle_has_no_external_paths():
    """Stage 5 D9/F15 superseded this test's old PYTHONPATH-token shape: a
    `.py` arg now resolves against cwd (the repo root, see
    `test_mcp_registry_launch_wiring.py` + `agent/deepseek/tests/
    test_mcp_bridge_spawn_cwd.py`), never a `${AMATERASU_IMPORT_ROOT}` token
    -- `agent/mcp/launch.py` itself, or a bare repo-relative script path
    (`hackerone`), are both now legitimate. What this test still guards:
    no DEAD external path (the old `claude-bug-bounty/` prefix) and no
    `.py` arg that reaches outside the repo (an absolute path, or one that
    walks up via `..`)."""
    text = BUNDLE.read_text()
    assert "claude-bug-bounty" not in text          # bug #8: dead external paths
    cfg = json.loads(text)
    for name, srv in cfg["mcpServers"].items():
        for arg in srv.get("args", []):
            if arg.endswith(".py"):
                assert not arg.startswith("/"), (name, arg)
                assert "${" not in arg, (name, arg)
                assert ".." not in Path(arg).parts, (name, arg)


def test_registry_has_cve_server():
    cfg = json.loads(BUNDLE.read_text())
    assert "cve" in cfg["mcpServers"]
    assert cfg["mcpServers"]["cve"]["args"] == ["-m", "cve_mcp.server"]


def test_cve_allowlist_prefix_matches_registry_key():
    """Renaming the registry key (or the allowlist prefix) without updating
    the other should fail here instead of silently disabling the tools."""
    from amaterasu.agent.provider import DEFAULT_ALLOWED
    cfg = json.loads(BUNDLE.read_text())
    key = next(k for k in cfg["mcpServers"] if "cve" in k)
    cve_tools = [n for n in DEFAULT_ALLOWED if "cve" in n]
    assert cve_tools
    assert all(n.startswith(f"mcp__{key}__") for n in cve_tools)
