import json

from amaterasu.arsenal.extract import parse_tool_dir, parse_script, walk, write_inventory


def test_parse_tool_dir(tmp_path):
    d = tmp_path / "XSStrike"
    d.mkdir()
    (d / "README.md").write_text("# XSStrike\n\nAdvanced XSS detection suite.", encoding="utf-8")
    a = parse_tool_dir(d, "tooling", "tooling", "utility", "tool")
    assert a.id == "tooling/XSStrike"
    assert a.kind == "tool"
    assert a.has_code is True
    assert a.has_tooling is True
    assert "XSS detection" in a.description


def test_parse_script(tmp_path):
    p = tmp_path / "recon_pipeline.py"
    p.write_text("# recon pipeline\nprint('x')", encoding="utf-8")
    a = parse_script(p, "scripts", "scripts", "utility", "tool")
    assert a.id == "scripts/recon_pipeline"
    assert a.has_code is True
    assert a.kind == "tool"


def test_walk_over_fake_tree(tmp_path, monkeypatch):
    skills = tmp_path / "lib" / "skills" / "hunt-ssrf"
    skills.mkdir(parents=True)
    (skills / "SKILL.md").write_text(
        '---\nname: hunt-ssrf\ndescription: "SSRF to RCE"\n---\nbody', encoding="utf-8")
    refs = tmp_path / "refs"
    refs.mkdir()
    (refs / "idor.md").write_text("# IDOR\n\nInsecure direct object reference.", encoding="utf-8")

    sources = [
        {"root": "lib/skills", "source": "Lib", "short": "lib",
         "parser": "yaml_skill", "glob": "*/SKILL.md", "category": None, "kind": "skill"},
        {"root": "refs", "source": "Refs", "short": "refs",
         "parser": "markdown_doc", "glob": "*.md", "category": "vuln-ref", "kind": "reference"},
        {"root": "nonexistent", "source": "X", "short": "x",
         "parser": "markdown_doc", "glob": "*.md", "category": None, "kind": "reference"},
    ]
    assets = walk(sources=sources, workspace=tmp_path)
    ids = [a.id for a in assets]
    assert ids == sorted(ids)                  # stable sort
    assert "lib/hunt-ssrf" in ids
    assert "refs/idor" in ids
    assert len(assets) == 2                     # missing root skipped, no crash


def test_write_inventory_roundtrip(tmp_path, monkeypatch):
    from amaterasu.arsenal.models import RawAsset
    out = tmp_path / "raw.json"
    monkeypatch.setattr("amaterasu.arsenal.extract.RAW_INVENTORY", out)
    a = RawAsset(id="lib/x", source="L", path="p", name="x", description=None,
                 vuln_class=None, category=None, has_code=False, has_tooling=False, kind="skill")
    write_inventory([a])
    data = json.loads(out.read_text())
    assert data[0]["id"] == "lib/x"
