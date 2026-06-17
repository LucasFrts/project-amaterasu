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
                # vendored python servers must live inside amaterasu/
                assert arg.startswith("amaterasu/") or "-m" in srv["args"], (name, arg)
