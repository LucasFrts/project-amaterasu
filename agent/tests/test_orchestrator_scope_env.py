import json, os
from pathlib import Path


def test_mcp_bundle_registers_arsenal():
    """Stage 5 D9/F15: arsenal now routes through `agent/mcp/launch.py`
    (self-rooting, no `${AMATERASU_IMPORT_ROOT}` token) instead of the old
    bare `-m amaterasu...` form -- see `test_mcp_registry_launch_wiring.py`."""
    reg = json.loads(Path("agent/mcp/amaterasu-mcp.json").read_text())
    a = reg["mcpServers"]["arsenal"]
    assert a["command"] == "python3"
    assert a["args"] == ["agent/mcp/launch.py", "amaterasu.agent.mcp.arsenal_mcp_server"]


def test_main_exports_scope_file(monkeypatch, tmp_path):
    import amaterasu.agent.orchestrator as orch
    monkeypatch.setattr(orch, "run", lambda *a, **k: orch.Apex.__new__(orch.Apex))
    monkeypatch.setattr(orch, "_read_scope", lambda s: ["*.h.com"])
    monkeypatch.setattr(orch, "_read_out_scope", lambda s: [])
    monkeypatch.setattr(orch, "_read_context", lambda s: "")
    scope = str(tmp_path / "scope"); Path(scope).write_text("h.com\n")
    # main()'s post-run print touches apex.state, which the bare Apex.__new__()
    # stub above doesn't have — catch broadly so this test only exercises the
    # scope-file export (which happens earlier in main(), before run() is
    # called), not the full real run() behavior.
    try:
        orch.main(["h.com", "--scope", scope, "--mock", "--phases", "recon"])
    except (SystemExit, Exception):
        pass
    assert os.environ.get("AMATERASU_SCOPE_FILE") == scope


def test_main_exports_scope_file_as_an_absolute_path_even_when_given_relative(
        monkeypatch, tmp_path):
    """Stage 5 D9/F15: `arsenal_mcp_server`/`replay_mcp_server` now spawn
    with cwd = the repo root (McpBridge's cwd fix), not the orchestrator's
    own cwd (the import root, one level up) -- so a RELATIVE `--scope`
    path, resolved by the CLI user against the orchestrator's cwd, must be
    exported as an ABSOLUTE path. Exporting it unresolved would make the
    scope gate inside arsenal/replay look for the scope file relative to
    the wrong directory and fail closed."""
    import amaterasu.agent.orchestrator as orch
    monkeypatch.setattr(orch, "run", lambda *a, **k: orch.Apex.__new__(orch.Apex))
    monkeypatch.setattr(orch, "_read_scope", lambda s: ["*.h.com"])
    monkeypatch.setattr(orch, "_read_out_scope", lambda s: [])
    monkeypatch.setattr(orch, "_read_context", lambda s: "")
    scope_dir = tmp_path / "scope"
    scope_dir.mkdir()
    (scope_dir / "00-scope.md").write_text("h.com\n")
    monkeypatch.chdir(tmp_path)
    try:
        orch.main(["h.com", "--scope", "scope", "--mock", "--phases", "recon"])
    except (SystemExit, Exception):
        pass
    exported = os.environ.get("AMATERASU_SCOPE_FILE")
    assert exported is not None
    assert os.path.isabs(exported), f"AMATERASU_SCOPE_FILE not absolute: {exported!r}"
    assert os.path.realpath(exported) == os.path.realpath(str(scope_dir))
