from pathlib import Path

import pytest

from amaterasu.agent.battery.loader import load_template_file, load_templates

HERE = Path(__file__).resolve().parent
EXAMPLE_TEMPLATE_PATH = HERE.parent / "templates" / "_example" / "xss-reflected-marker.yaml"
EXAMPLE_TEMPLATE_TEXT = EXAMPLE_TEMPLATE_PATH.read_text()


def test_loads_valid_template():
    t = load_template_file(EXAMPLE_TEMPLATE_PATH)
    assert t.id == "xss-reflected-marker"
    assert t.vuln_class == "xss"
    assert t.tier == "strong"
    assert t.send.inject_at == "param"
    assert t.oracle.type == "reflection"
    assert t.match.tech_sig == ["*"]
    assert "search" in t.match.param_profile


def test_rejects_template_missing_required_field(tmp_path):
    bad = tmp_path / "bad.yaml"
    bad.write_text("id: x\nvuln_class: xss\n")  # no send/oracle
    with pytest.raises(ValueError):
        load_template_file(bad)


def test_load_templates_skips_malformed(tmp_path):
    (tmp_path / "ok.yaml").write_text(EXAMPLE_TEMPLATE_TEXT)
    (tmp_path / "bad.yaml").write_text("id: x\n")  # malformed -> skipped
    out = load_templates(tmp_path)
    assert [t.id for t in out] == ["xss-reflected-marker"]
