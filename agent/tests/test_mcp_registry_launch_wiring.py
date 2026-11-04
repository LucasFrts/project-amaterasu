"""Stage 5 D9/F15 — the registry is wired through `agent/mcp/launch.py`
instead of `${AMATERASU_IMPORT_ROOT}`.

Every amaterasu-importing python server (`rag`, `arsenal`, `replay`,
`memory`) now spells its args as
`["agent/mcp/launch.py", "amaterasu.<dotted.module>"]` -- a repo-root-relative
path, resolved under the cwd fix in `McpBridge`/`McpStdioSession`
(`agent/deepseek/tests/test_mcp_bridge_spawn_cwd.py`) and under Claude Code's
own project-`.mcp.json` convention (cwd = the launch directory, confirmed by
binary-string analysis -- see the 2026-10-31 round-2 note in
docs/superpowers/plans/2026-10-24-mcp-import-rooting.md). None of them carry
an `env` block or a `${AMATERASU_IMPORT_ROOT}` token any more -- the variable
is deleted from the registry contract entirely, closing F12/F15 by
construction rather than by validating a value that can no longer appear.

`hackerone` imports no amaterasu code at all (`dependencies/mcp/hackerone-mcp/
server.py` has no `from amaterasu...`/`import amaterasu` anywhere), so it
needs neither `launch.py` nor any token -- just the bare repo-root-relative
script path, which resolves directly once cwd is fixed.

`cve`/`burp`/`chrome` are unaffected (`cve` imports from site-packages,
`burp`/`chrome` are not python3-amaterasu servers at all) -- their existing
pins in `test_mcp_registry_rooting.py` keep applying unchanged."""
import json
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[2]
_REGISTRY = _ROOT / "agent" / "mcp" / "amaterasu-mcp.json"
_ROOT_MCP_JSON = _ROOT / ".mcp.json"

_LAUNCH_SERVERS = ("rag", "arsenal", "replay", "memory")


@pytest.mark.parametrize("registry_path", [_REGISTRY, _ROOT_MCP_JSON])
def test_amaterasu_importing_servers_route_through_launch_py(registry_path):
    data = json.loads(registry_path.read_text())
    servers = data["mcpServers"]
    for name in _LAUNCH_SERVERS:
        cfg = servers[name]
        assert cfg["command"] == "python3"
        assert cfg["args"][0] == "agent/mcp/launch.py", (
            f"{name!r} must launch through agent/mcp/launch.py, got {cfg['args']!r}"
        )
        assert "env" not in cfg, f"{name!r} must carry no env block any more: {cfg!r}"
        assert not any("${" in a for a in cfg["args"]), (
            f"{name!r} must carry no ${{...}} token any more: {cfg['args']!r}"
        )


@pytest.mark.parametrize("registry_path", [_REGISTRY, _ROOT_MCP_JSON])
def test_hackerone_is_a_bare_repo_relative_script_path(registry_path):
    data = json.loads(registry_path.read_text())
    cfg = data["mcpServers"]["hackerone"]
    assert cfg["command"] == "python3"
    assert cfg["args"] == ["dependencies/mcp/hackerone-mcp/server.py"]
    assert "env" not in cfg
    resolved = _ROOT / cfg["args"][0]
    assert resolved.exists(), f"resolved hackerone script does not exist: {resolved}"


def test_launch_py_target_modules_resolve_to_real_amaterasu_modules():
    """The dotted module name each launch.py invocation names must actually
    import under the real import root -- catches a typo'd module path that
    would otherwise only surface as a live CONNECTION_CLOSED."""
    import importlib

    from amaterasu.agent.mcp.rooting import import_root

    data = json.loads(_REGISTRY.read_text())
    for name in _LAUNCH_SERVERS:
        module = data["mcpServers"][name]["args"][1]
        assert module.startswith("amaterasu."), module
        # import_root() is already on sys.path in this test process (conftest.py).
        importlib.import_module(module)


def test_two_registries_still_byte_identical_including_launch_wiring():
    assert json.loads(_REGISTRY.read_text()) == json.loads(_ROOT_MCP_JSON.read_text())
