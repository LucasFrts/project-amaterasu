import json
from pathlib import Path


def test_plugin_manifest_valid():
    # plugin.json describes the plugin itself: name + description (no plugins[])
    data = json.loads(Path("amaterasu/.claude-plugin/plugin.json").read_text())
    assert data["name"] == "amaterasu"
    assert data["description"]
    assert "plugins" not in data            # plugins[] belongs in marketplace.json


def test_marketplace_manifest_valid():
    # marketplace.json lists the plugins it offers (Claude Code marketplace schema)
    data = json.loads(Path("amaterasu/.claude-plugin/marketplace.json").read_text())
    assert data["name"] == "amaterasu"
    assert isinstance(data["plugins"], list) and data["plugins"]
    assert data["plugins"][0]["name"] == "amaterasu"
    assert data["plugins"][0]["source"] == "./"
