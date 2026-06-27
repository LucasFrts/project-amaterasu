from amaterasu.rag.ingest import parse_md
from amaterasu.rag.config import ARSENAL_SKILLS

_REQUIRED_FM = ("name", "doc_id", "capability_id", "category",
                "vuln_class", "impact_tier", "description", "sources", "tags")
_VERTICALS = ("healthcare", "finance", "ics", "iot", "government", "maritime")

def test_sector_intel_reference_parses_and_is_complete():
    path = ARSENAL_SKILLS / "sector-intel-reference" / "SKILL.md"
    fm, body = parse_md(path.read_text())
    # frontmatter schema
    for key in _REQUIRED_FM:
        assert key in fm, f"missing frontmatter key: {key}"
    assert fm["name"] == "sector-intel-reference"
    assert fm["doc_id"] == "sector-intel-reference"
    assert fm["capability_id"] == "sector-intel-reference"
    assert int(fm["impact_tier"]) == 3
    assert fm["category"] == "reference"
    assert "recon-skills" in str(fm["sources"]).lower()
    # all 6 verticals named in the body
    low = body.lower()
    for v in _VERTICALS:
        assert v in low, f"vertical not covered: {v}"
    # ICS active-probing caution preserved
    assert "roe" in low or "rules of engagement" in low
    # non-trivial
    assert len(body) > 1800
