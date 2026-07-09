import json
from pathlib import Path

import amaterasu.agent.mcp.memory_mcp_server as srv


def test_stores_none_without_env(monkeypatch):
    monkeypatch.delenv("AMATERASU_APEX_DIR", raising=False)
    monkeypatch.delenv("AMATERASU_RUN_ID", raising=False)
    run_store, target_store = srv._stores()
    assert run_store is None and target_store is None


def test_stores_point_at_run_and_target_dirs(monkeypatch, tmp_path):
    monkeypatch.setenv("AMATERASU_APEX_DIR", str(tmp_path))
    monkeypatch.setenv("AMATERASU_RUN_ID", "run-0007")
    run_store, target_store = srv._stores()
    assert Path(run_store.path) == tmp_path / "run-0007" / "run-memory" / "chroma"
    assert Path(target_store.path) == tmp_path / "memory" / "chroma"


def test_registry_has_memory_server():
    reg = json.loads(
        (Path(__file__).resolve().parents[1] / "mcp" / "amaterasu-mcp.json").read_text())
    assert "memory" in reg["mcpServers"]
    assert reg["mcpServers"]["memory"]["args"][-1].endswith("memory_mcp_server")


def test_recall_granted_to_hunt_tools():
    from amaterasu.agent.provider import DEFAULT_ALLOWED
    assert "mcp__memory__recall" in DEFAULT_ALLOWED
