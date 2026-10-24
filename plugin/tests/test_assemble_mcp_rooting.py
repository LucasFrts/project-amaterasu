"""Task 4 — `assemble()` materializes the import root into the generated
`.mcp.json`, because an installed plugin is launched by Claude Code from an
unknown cwd with no chance to export `AMATERASU_IMPORT_ROOT` first. The
TRACKED registry (`agent/mcp/amaterasu-mcp.json`) must stay untouched —
only the generated copy gets the absolute substitution."""
import json
from pathlib import Path

from amaterasu.agent.mcp.rooting import import_root
from amaterasu.plugin.assemble import assemble

_REAL_REGISTRY = Path(__file__).resolve().parents[2] / "agent" / "mcp" / "amaterasu-mcp.json"


def _fake_root(tmp_path):
    (tmp_path / "arsenal" / "skills").mkdir(parents=True)
    (tmp_path / "agent" / "roles").mkdir(parents=True)
    mcp_dir = tmp_path / "agent" / "mcp"
    mcp_dir.mkdir(parents=True)
    # Use the real tracked registry's content so the test exercises the
    # actual ${AMATERASU_IMPORT_ROOT} tokens Task 3 landed.
    (mcp_dir / "amaterasu-mcp.json").write_text(_REAL_REGISTRY.read_text(), encoding="utf-8")
    return tmp_path


def test_generated_mcp_json_has_absolute_pythonpath_for_every_python_server(tmp_path):
    root = _fake_root(tmp_path)
    before = _REAL_REGISTRY.read_text()
    assemble(root, link=False)
    after = _REAL_REGISTRY.read_text()

    assert before == after, "the tracked registry must not be rewritten in place"

    generated = json.loads((root / ".mcp.json").read_text())
    expected_root = str(import_root())
    python_servers = {name: cfg for name, cfg in generated["mcpServers"].items()
                       if cfg.get("command") == "python3"}
    assert python_servers, "expected at least one python3 server in the registry"
    for name, cfg in python_servers.items():
        assert cfg["env"]["PYTHONPATH"] == expected_root, (
            f"server {name!r} PYTHONPATH not materialized to the absolute root: "
            f"{cfg.get('env')!r}"
        )


def test_generated_mcp_json_has_no_unexpanded_placeholder(tmp_path):
    root = _fake_root(tmp_path)
    assemble(root, link=False)
    text = (root / ".mcp.json").read_text()
    assert "${AMATERASU_IMPORT_ROOT}" not in text


def test_mcp_servers_count_unchanged(tmp_path):
    root = _fake_root(tmp_path)
    counts = assemble(root, link=False)
    expected = len(json.loads(_REAL_REGISTRY.read_text())["mcpServers"])
    assert counts["mcp_servers"] == expected
