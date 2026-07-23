from amaterasu.agent import personas
from amaterasu.agent.vuln_catalog import CATALOG, normalize_vuln_class
from amaterasu.agent import fingerprint as fp_mod

def test_jwt_in_catalog_and_resolves_to_skill():
    assert "jwt" in CATALOG
    assert personas.skill_dir_for("jwt") == "jwt-attack"

def test_jwt_tech_rule_emits_on_fingerprint_token():
    fp = {"server": {"tech": ["jwt"], "headers": {}}}
    sigs = personas.tech_signals(fp)
    assert any(s["vuln_class"] == "jwt" for s in sigs)

def test_fingerprint_flags_jwt_from_jwt_shaped_cookie():
    # a JWT-shaped Set-Cookie value must add the "jwt" tech token
    header_val = "session=eyJhbGciOiJIUzI1NiJ9.eyJ1c2VyIjoxfQ.abcDEF123"
    assert fp_mod._has_jwt_token({"set-cookie": header_val}) is True
    assert fp_mod._has_jwt_token({"set-cookie": "session=plainvalue"}) is False
