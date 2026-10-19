from amaterasu.agent.personas import build_context


def test_verifier_persona_and_skill_inlined():
    ctx = build_context("verifier")
    assert "AGENT PERSONA (verifier)" in ctx
    assert "SKILL: finding-validation" in ctx
