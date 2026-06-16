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
