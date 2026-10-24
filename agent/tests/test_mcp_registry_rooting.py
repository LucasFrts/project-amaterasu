"""Task 3 — the tracked MCP registry expresses import rooting via
`${AMATERASU_IMPORT_ROOT}` (never a hardcoded absolute path), and
ClaudeCodeProvider actually exports that root to the `claude` child it
spawns (the child is what launches the python MCP servers; it can only
inherit what its own env carries)."""
import json
from pathlib import Path

import pytest

from amaterasu.agent import provider as prov
from amaterasu.agent.mcp.rooting import import_root
from amaterasu.agent.provider import ClaudeCodeProvider

_BUNDLE = Path(__file__).resolve().parents[1] / "mcp" / "amaterasu-mcp.json"


def _registry() -> dict:
    return json.loads(_BUNDLE.read_text())


def test_every_python3_server_has_pythonpath_rooted_via_the_env_var():
    data = _registry()
    python_servers = {name: cfg for name, cfg in data["mcpServers"].items()
                       if cfg.get("command") == "python3"}
    assert python_servers, "expected at least one python3 server in the registry"
    for name, cfg in python_servers.items():
        env = cfg.get("env") or {}
        assert env.get("PYTHONPATH") == "${AMATERASU_IMPORT_ROOT}", (
            f"server {name!r} must set env.PYTHONPATH to ${{AMATERASU_IMPORT_ROOT}}, got {env!r}"
        )


def test_hackerone_script_path_is_cwd_independent_and_resolves():
    data = _registry()
    args = data["mcpServers"]["hackerone"]["args"]
    assert any("${AMATERASU_IMPORT_ROOT}" in a for a in args), (
        "hackerone's script path must route through ${AMATERASU_IMPORT_ROOT}, "
        f"not a cwd-relative path: {args!r}"
    )
    resolved = [a.replace("${AMATERASU_IMPORT_ROOT}", str(import_root())) for a in args]
    script = next(a for a in resolved if a.endswith("server.py"))
    assert Path(script).exists(), f"resolved hackerone script does not exist: {script}"


def test_registry_file_contains_no_absolute_filesystem_path():
    text = _BUNDLE.read_text()
    # CLAUDE.md: the import root is resolved relatively, never hardcoded.
    # An absolute posix path inside a JSON string value starts with a quote
    # then a slash; this repo's own checkout path must not leak into the
    # tracked file.
    root = str(import_root())
    assert root not in text
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith('"') and ('": "/' in stripped or stripped.count('"/') > 0):
            # allow values that are themselves just "/" paths with no drive
            # markers other than the legitimate "${...}"-only forms already
            # checked above; flag anything that looks like a real rooted path.
            for token in stripped.split('"'):
                if token.startswith("/") and len(token) > 1:
                    pytest.fail(f"absolute path literal found in registry: {token!r} (line: {line!r})")


class _CP:
    def __init__(self, out):
        self.returncode, self.stdout, self.stderr = 0, out, ""


def test_claude_provider_passes_import_root_env_to_child_when_mcp_config_set(monkeypatch, tmp_path):
    captured = {}

    def fake_run(cmd, capture_output, text, timeout, **kwargs):
        captured["cmd"] = cmd
        captured["kwargs"] = kwargs
        return _CP(json.dumps({"result": "OUT"}))

    monkeypatch.setattr(prov.subprocess, "run", fake_run)
    cfg = tmp_path / "b.json"
    cfg.write_text("{}")

    ClaudeCodeProvider(mcp_config=cfg).complete_ex(
        "p", model="m", max_turns=1, timeout=1, tools_on=False)

    env = captured["kwargs"].get("env")
    assert env is not None, "complete_ex must pass env= to the claude child when mcp_config is set"
    assert env.get("AMATERASU_IMPORT_ROOT") == str(import_root())
    assert env.get("PYTHONPATH", "").split(__import__("os").pathsep)[0] == str(import_root())


def test_claude_provider_without_mcp_config_does_not_require_env(monkeypatch, tmp_path):
    """No MCP hands dispatched -> no python MCP server is being launched by
    this child, so rooting is a no-op here; this just pins that the
    no-mcp path keeps working unchanged."""
    captured = {}

    def fake_run(cmd, capture_output, text, timeout, **kwargs):
        captured["cmd"] = cmd
        captured["kwargs"] = kwargs
        return _CP(json.dumps({"result": "OUT"}))

    monkeypatch.setattr(prov.subprocess, "run", fake_run)
    out = ClaudeCodeProvider().complete("p", model="m", max_turns=1, timeout=1, tools_on=False)
    assert out == "OUT"
