import json
from pathlib import Path


def test_plugin_manifest_valid():
    data = json.loads(Path("amaterasu/.claude-plugin/plugin.json").read_text())
    assert data["name"] == "amaterasu"
    assert isinstance(data["plugins"], list) and data["plugins"]
    assert data["plugins"][0]["name"] == "amaterasu"


def test_marketplace_manifest_valid():
    data = json.loads(Path("amaterasu/.claude-plugin/marketplace.json").read_text())
    assert data["name"] == "amaterasu"
    assert data["plugins"]
