import json
from pathlib import Path

BUNDLE = Path(__file__).resolve().parents[1] / "mcp" / "amaterasu-mcp.json"


def test_bundle_has_no_external_paths():
    text = BUNDLE.read_text()
    assert "claude-bug-bounty" not in text          # bug #8: dead external paths
    cfg = json.loads(text)
    for name, srv in cfg["mcpServers"].items():
        for arg in srv.get("args", []):
            if arg.endswith(".py"):
                # vendored python servers must live inside amaterasu/ — either
                # repo-relative, or rooted via ${AMATERASU_IMPORT_ROOT} (Task 3,
                # docs/superpowers/plans/2026-10-24-mcp-import-rooting.md) so the
                # path resolves regardless of the spawning process' cwd.
                assert (arg.startswith("amaterasu/")
                        or arg.startswith("${AMATERASU_IMPORT_ROOT}/amaterasu/")
                        or "-m" in srv["args"]), (name, arg)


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
