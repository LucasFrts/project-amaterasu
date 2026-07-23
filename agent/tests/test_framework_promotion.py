from amaterasu.agent import personas
from amaterasu.agent.vuln_catalog import CATALOG

FRAMEWORKS = {
    "laravel": ("hunt-laravel", "laravel"),
    "nodejs": ("hunt-nodejs", "express"),
    "nextjs": ("hunt-nextjs", "next.js"),
    "springboot": ("hunt-springboot", "spring"),
}

def test_framework_classes_in_catalog_and_resolve():
    for cls, (skill_dir, _tok) in FRAMEWORKS.items():
        assert cls in CATALOG, f"{cls} missing from CATALOG"
        assert personas.skill_dir_for(cls) == skill_dir

def test_framework_tech_rules_emit_on_token():
    for cls, (_skill, token) in FRAMEWORKS.items():
        fp = {"server": {"tech": [token], "headers": {}}}
        sigs = personas.tech_signals(fp)
        assert any(s["vuln_class"] == cls for s in sigs), f"{cls} not emitted for {token}"

def test_framework_specific_hunting_stays_reference_only():
    assert "framework-specific-hunting" in personas._REFERENCE_ONLY
