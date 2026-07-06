import json, os
from pathlib import Path


def test_mcp_bundle_registers_arsenal():
    reg = json.loads(Path("agent/mcp/amaterasu-mcp.json").read_text())
    a = reg["mcpServers"]["arsenal"]
    assert a["command"] == "python3"
    assert a["args"] == ["-m", "amaterasu.agent.mcp.arsenal_mcp_server"]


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
