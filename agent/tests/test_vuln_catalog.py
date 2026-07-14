from amaterasu.agent.vuln_catalog import (
    CATALOG, always_on_classes, always_on_leads,
)
from amaterasu.agent.personas import skill_dir_for


def test_every_catalog_class_resolves_to_a_skill():
    # skill-filter safety: an unresolvable class would be silently dropped.
    for cls in CATALOG:
        assert skill_dir_for(cls) is not None, f"{cls} has no skill"


def test_always_on_includes_baseline_classes():
    got = set(always_on_classes())
    assert {"security-misconfig", "info-disclosure", "cors", "host-header"} <= got


def test_always_on_leads_are_suspected_shaped():
    leads = always_on_leads("example.com")
    assert leads, "expected baseline leads"
    for l in leads:
        assert set(l) >= {"vuln_class", "signal", "confidence", "evidence"}
        assert l["vuln_class"] in always_on_classes()
        assert 0.0 < l["confidence"] <= 1.0


def test_catalog_tiers_are_valid():
    valid = {"always-on", "tech-conditional", "endpoint-conditional", "kb-proposed"}
    for cls, meta in CATALOG.items():
        assert meta["tier"] in valid
