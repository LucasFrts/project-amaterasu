from pathlib import Path

import pytest

from amaterasu.eval.manifest import load_manifest

SPEC = Path(__file__).resolve().parent.parent / "specs" / "juice-shop.yaml"


def test_load_manifest_returns_entries_with_required_keys():
    entries = load_manifest(SPEC)
    assert len(entries) >= 10
    required = {"id", "vuln_class", "endpoint_hint", "expected_phase", "challenge_key"}
    for e in entries:
        assert required <= set(e), f"missing keys in {e.get('id')}"
    ids = [e["id"] for e in entries]
    assert len(ids) == len(set(ids)), "duplicate manifest ids"


def test_load_manifest_rejects_missing_required_key(tmp_path):
    bad = tmp_path / "bad.yaml"
    bad.write_text("- id: x\n  vuln_class: sqli\n", encoding="utf-8")
    with pytest.raises(ValueError):
        load_manifest(bad)
