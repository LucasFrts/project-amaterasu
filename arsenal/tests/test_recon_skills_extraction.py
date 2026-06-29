from amaterasu.rag.ingest import parse_md, build_chunks
from amaterasu.rag.config import ARSENAL_SKILLS

# amaterasu frontmatter keys RAG/ingest depend on (rag/ingest.py).
_REQUIRED_FM = ("name", "doc_id", "capability_id", "category", "vuln_class",
                "impact_tier", "description", "sources")


def _assert_new_skill(name: str, expect_tier: int, min_chars: int = 1800):
    """Validate a NEW arsenal skill: frontmatter schema, RAG-ingestability,
    pre-set impact tier, attribution, and a substantive (non-stub) body."""
    path = ARSENAL_SKILLS / name / "SKILL.md"
    assert path.exists(), f"{name}/SKILL.md missing"
    fm, body = parse_md(path.read_text(encoding="utf-8"))
    for key in _REQUIRED_FM:
        assert fm.get(key) not in (None, ""), f"{name}: missing frontmatter '{key}'"
    assert fm["name"] == name
    assert fm["doc_id"] == name
    assert fm["impact_tier"] == expect_tier
    assert any("recon-skills" in str(s) for s in fm["sources"]), \
        f"{name}: sources must attribute recon-skills"
    chunks = build_chunks(fm, body, "arsenal")
    assert chunks, f"{name}: produced no chunks"
    assert chunks[0].impact_tier == expect_tier
    assert len(body) >= min_chars, f"{name}: body too short ({len(body)} < {min_chars})"


def _assert_new_skill_src(name: str, expect_tier: int, source_token: str,
                          min_chars: int = 1800):
    """Like _assert_new_skill but attribution token is caller-supplied
    (e.g. 'PayloadsAllTheThings' for GPL-clean payload skills)."""
    path = ARSENAL_SKILLS / name / "SKILL.md"
    assert path.exists(), f"{name}/SKILL.md missing"
    fm, body = parse_md(path.read_text(encoding="utf-8"))
    for key in _REQUIRED_FM:
        assert fm.get(key) not in (None, ""), f"{name}: missing frontmatter '{key}'"
    assert fm["name"] == name
    assert fm["doc_id"] == name
    assert fm["impact_tier"] == expect_tier
    assert any(source_token in str(s) for s in fm["sources"]), \
        f"{name}: sources must attribute {source_token}"
    chunks = build_chunks(fm, body, "arsenal")
    assert chunks, f"{name}: produced no chunks"
    assert chunks[0].impact_tier == expect_tier
    assert len(body) >= min_chars, f"{name}: body too short ({len(body)} < {min_chars})"


def test_wordpress_hunting_skill():
    _assert_new_skill("wordpress-hunting", expect_tier=1)


def test_firebase_hunting_skill():
    _assert_new_skill("firebase-hunting", expect_tier=1)


def test_supabase_hunting_skill():
    _assert_new_skill("supabase-hunting", expect_tier=1)


def test_grpc_hunting_skill():
    _assert_new_skill("grpc-hunting", expect_tier=2)


def test_attack_patterns_reference_skill():
    _assert_new_skill("attack-patterns-reference", expect_tier=3)


def test_google_dorks_catalog_skill():
    _assert_new_skill("google-dorks-catalog", expect_tier=3, min_chars=1200)


def test_pentest_playbook_new_reference_skill():
    _assert_new_skill("pentest-playbook", expect_tier=3, min_chars=1200)


def test_recon_playbook_new_reference_skill():
    _assert_new_skill("recon-playbook", expect_tier=3, min_chars=1500)


def test_cross_wave_delta_analysis_new_reference_skill():
    _assert_new_skill("cross-wave-delta-analysis", expect_tier=3, min_chars=1200)


def _assert_enriched(name: str, new_section: str, preserved_marker: str):
    """Validate an APPEND-ONLY enrich: the new section is present AND a
    pre-existing marker survives (proves nothing was clobbered)."""
    path = ARSENAL_SKILLS / name / "SKILL.md"
    text = path.read_text(encoding="utf-8")
    assert new_section in text, f"{name}: missing appended section {new_section!r}"
    assert preserved_marker in text, \
        f"{name}: pre-existing content {preserved_marker!r} was clobbered"


def test_oauth_saml_sso_enriched_append_only():
    _assert_enriched("oauth-saml-sso", "## Field techniques (bb context)", "name: oauth-saml-sso")


def test_auth_bypass_enriched_append_only():
    _assert_enriched("auth-bypass", "## Field techniques (bb context)", "name: auth-bypass")


def test_attack_patterns_reference_chains_appended():
    _assert_enriched("attack-patterns-reference", "## Cross-attack chains (bb context)", "P-01")


def test_wordpress_hunting_full_compromise_appended():
    _assert_enriched("wordpress-hunting", "## Full-compromise chain (bb context)", "## Chains")


def test_new_lane2_skills_are_ingestable():
    for name in ("pentest-playbook", "recon-playbook", "cross-wave-delta-analysis"):
        fm, body = parse_md((ARSENAL_SKILLS / name / "SKILL.md").read_text(encoding="utf-8"))
        chunks = build_chunks(fm, body, "arsenal")
        assert chunks, f"{name}: produced no RAG chunks"
        assert fm["impact_tier"] == 3


def test_vuln_test_checklists_new_skill():
    _assert_new_skill_src("vuln-test-checklists", expect_tier=3,
                          source_token="PayloadsAllTheThings", min_chars=4000)


def test_vuln_test_checklists_has_orphan_payloads():
    text = (ARSENAL_SKILLS / "vuln-test-checklists" / "SKILL.md").read_text(encoding="utf-8")
    for marker in ("## CSPT", "## Mass assignment", "## DOM clobbering", "## ORM leak"):
        assert marker in text, f"missing orphan section {marker!r}"
    assert text.count("> Source: PayloadsAllTheThings (MIT)") >= 4
