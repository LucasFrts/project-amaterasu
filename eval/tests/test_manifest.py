from pathlib import Path

import pytest

from amaterasu.eval.manifest import load_manifest

SPEC = Path(__file__).resolve().parent.parent / "specs" / "juice-shop.yaml"


def test_load_manifest_returns_entries_with_required_keys():
    entries = load_manifest(SPEC)
    assert len(entries) >= 10
    required = {"id", "vuln_class", "expected_phase", "challenge_key"}
    for e in entries:
        assert required <= set(e), f"missing keys in {e.get('id')}"
    ids = [e["id"] for e in entries]
    assert len(ids) == len(set(ids)), "duplicate manifest ids"


def test_load_manifest_rejects_missing_required_key(tmp_path):
    bad = tmp_path / "bad.yaml"
    bad.write_text("- id: x\n  vuln_class: sqli\n", encoding="utf-8")
    with pytest.raises(ValueError):
        load_manifest(bad)


def test_load_manifest_endpoint_hint_optional(tmp_path):
    f = tmp_path / "m.yaml"
    f.write_text("- id: a\n  vuln_class: xss\n  expected_phase: hunt\n"
                 "  challenge_key: DOM XSS\n", encoding="utf-8")
    entries = load_manifest(f)
    assert entries[0]["id"] == "a"
    assert "endpoint_hint" not in entries[0]


def test_load_manifest_directory_merges(tmp_path):
    d = tmp_path / "specs"
    d.mkdir()
    (d / "xss.yaml").write_text("- id: x\n  vuln_class: xss\n  expected_phase: hunt\n"
                                "  challenge_key: DOM XSS\n", encoding="utf-8")
    (d / "injection.yaml").write_text("- id: i\n  vuln_class: injection\n  expected_phase: hunt\n"
                                      "  challenge_key: Login Admin\n", encoding="utf-8")
    entries = load_manifest(d)
    assert {e["id"] for e in entries} == {"x", "i"}
