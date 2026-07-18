from pathlib import Path
from amaterasu.agent.config import SKILLS_DIR

REFRESHED = {
    "recon-playbook": ["Optimal Threading Limits", "UA Rotation", "Rate Limiting Evasion"],
    "pentest-playbook": ["Pivot Triggers", "3-Attempt Rule", "Lateral Discovery Checklist"],
    "attack-patterns-reference": ["Severity"],
    "cross-wave-delta-analysis": ["Delta"],
    "sector-intel-reference": ["Sector"],
}

def test_reference_playbooks_have_frontmatter_and_merged_sections():
    for name, markers in REFRESHED.items():
        body = (Path(SKILLS_DIR) / name / "SKILL.md").read_text(encoding="utf-8")
        assert body.startswith("---"), f"{name} lost its frontmatter"
        assert "capability_id:" in body.split("---", 2)[1], f"{name} missing capability_id"
        for m in markers:
            assert m.lower() in body.lower(), f"{name} missing merged section: {m}"
