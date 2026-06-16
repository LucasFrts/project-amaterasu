from amaterasu.arsenal.materialize import (
    extract_body, norm_hash, base_id, render_skill, render_source,
)

CAP = {
    "id": "ssrf-hunting", "category": "web", "vuln_class": "ssrf",
    "impact_tier": 1, "decision": "merge", "canonical": "bughunter/hunt-ssrf",
    "members": ["bughunter/hunt-ssrf", "bug-reaper/ssrf"],
    "merge_from": ["bug-reaper/ssrf"],
}


def test_extract_body_strips_frontmatter():
    text = '---\nname: x\ndescription: "d"\n---\n\n## Body\nreal content'
    assert extract_body(text) == "## Body\nreal content"


def test_extract_body_no_frontmatter_returns_text():
    assert extract_body("# Just markdown\nbody") == "# Just markdown\nbody"


def test_norm_hash_ignores_whitespace():
    assert norm_hash("a  b\n\nc") == norm_hash("a b c")


def test_base_id_strips_section_suffix():
    assert base_id("bughunter/hunt-rce#cmd-injection") == "bughunter/hunt-rce"
    assert base_id("bughunter/hunt-ssrf") == "bughunter/hunt-ssrf"


def test_render_skill_frontmatter_and_body():
    out = render_skill(CAP, "SSRF hunting skill desc", "## Crown Jewels\nbody")
    assert out.startswith("---\n")
    assert "name: ssrf-hunting" in out
    assert "capability_id: ssrf-hunting" in out
    assert "doc_id: ssrf-hunting" in out
    assert "impact_tier: 1" in out
    assert "vuln_class: ssrf" in out
    assert "decision: merge" in out
    assert "canonical: bughunter/hunt-ssrf" in out
    assert "tags: [ssrf]" in out
    assert "  - bughunter/hunt-ssrf" in out
    assert "  - bug-reaper/ssrf" in out
    assert out.rstrip().endswith("## Crown Jewels\nbody")


def test_render_skill_null_vuln_class_empty_tags():
    cap = dict(CAP, vuln_class=None, category=None)
    out = render_skill(cap, "d", "body")
    assert "vuln_class: null" in out
    assert "tags: []" in out
    assert "category: null" in out


def test_render_source_provenance_frontmatter():
    out = render_source(CAP, "bug-reaper/ssrf", "## High-Value Targets\nx")
    assert "source_id: bug-reaper/ssrf" in out
    assert "doc_id: ssrf-hunting__bug-reaper-ssrf" in out
    assert "capability_id: ssrf-hunting" in out
    assert "impact_tier: 1" in out
    assert "tags: [ssrf]" in out
    assert out.rstrip().endswith("## High-Value Targets\nx")


def test_render_escapes_quotes_in_description():
    out = render_skill(CAP, 'desc with "quotes" and \\ backslash', "body")
    import yaml
    fm = yaml.safe_load(out.split("---")[1])
    assert fm["description"] == 'desc with "quotes" and \\ backslash'


import json

from amaterasu.arsenal.materialize import materialize_capability, materialize_all


def _setup(tmp_path):
    (tmp_path / "hunt-ssrf.md").write_text(
        '---\nname: hunt-ssrf\ndescription: "deep ssrf"\n---\n\n## Body\nSSRF technique.',
        encoding="utf-8")
    (tmp_path / "br-ssrf.md").write_text(
        "# SSRF\n\nHigh-value SSRF targets list.", encoding="utf-8")
    (tmp_path / "dup.md").write_text(
        "## Body\nSSRF technique.", encoding="utf-8")   # body identical to hunt-ssrf
    inventory = {
        "bughunter/hunt-ssrf": {"path": str(tmp_path / "hunt-ssrf.md"),
                                "description": "deep ssrf"},
        "bug-reaper/ssrf": {"path": str(tmp_path / "br-ssrf.md"), "description": None},
        "cbb/ssrf-dup": {"path": str(tmp_path / "dup.md"), "description": None},
    }
    return inventory


def test_materialize_merge_writes_skill_and_distinct_sources(tmp_path):
    inv = _setup(tmp_path)
    cap = {
        "id": "ssrf-hunting", "category": "web", "vuln_class": "ssrf",
        "impact_tier": 1, "decision": "merge", "canonical": "bughunter/hunt-ssrf",
        "members": ["bughunter/hunt-ssrf", "bug-reaper/ssrf", "cbb/ssrf-dup"],
        "merge_from": ["bug-reaper/ssrf", "cbb/ssrf-dup"],
    }
    skills = tmp_path / "skills"
    written, n_sources, deduped = materialize_capability(cap, inv, skills)
    assert written == 1
    skill = (skills / "ssrf-hunting" / "SKILL.md").read_text()
    assert "## Body\nSSRF technique." in skill
    assert "name: ssrf-hunting" in skill
    assert (skills / "ssrf-hunting" / "sources" / "bug-reaper-ssrf.md").exists()
    assert not (skills / "ssrf-hunting" / "sources" / "cbb-ssrf-dup.md").exists()
    assert n_sources == 1
    assert deduped == 1


def test_materialize_adopt_no_sources_dir(tmp_path):
    inv = _setup(tmp_path)
    cap = {
        "id": "mfa-bypass", "category": "auth", "vuln_class": "auth-bypass",
        "impact_tier": 1, "decision": "adopt", "canonical": "bughunter/hunt-ssrf",
        "members": ["bughunter/hunt-ssrf"], "merge_from": [],
    }
    skills = tmp_path / "skills"
    materialize_capability(cap, inv, skills)
    assert (skills / "mfa-bypass" / "SKILL.md").exists()
    assert not (skills / "mfa-bypass" / "sources").exists()


def test_materialize_all_skips_drop_and_is_idempotent(tmp_path):
    inv = _setup(tmp_path)
    manifest = tmp_path / "manifest.yaml"
    manifest.write_text(
        "capabilities:\n"
        "  - {id: a, category: web, vuln_class: ssrf, impact_tier: 1, decision: adopt,"
        " canonical: bughunter/hunt-ssrf, members: [bughunter/hunt-ssrf], merge_from: []}\n"
        "  - {id: z, category: web, vuln_class: null, impact_tier: 3, decision: drop,"
        " canonical: null, members: [bug-reaper/ssrf], merge_from: []}\n",
        encoding="utf-8")
    inv_path = tmp_path / "inv.json"
    inv_path.write_text(json.dumps([
        {"id": k, **v} for k, v in inv.items()]), encoding="utf-8")
    skills = tmp_path / "skills"
    n = materialize_all(manifest, inv_path, skills)
    assert n == 1
    assert (skills / "a" / "SKILL.md").exists()
    assert not (skills / "z").exists()
    assert materialize_all(manifest, inv_path, skills) == 1
