from amaterasu.agent.personas import build_context


def test_explorer_persona_and_skill_reachable():
    ctx = build_context("explorer")
    assert "AGENT PERSONA (explorer)" in ctx
    assert "SKILL: web-recon-pipeline" in ctx


def test_coordinator_persona_and_skill_reachable():
    ctx = build_context("coordinator")
    assert "AGENT PERSONA (coordinator)" in ctx
    assert "SKILL: methodology-mindset" in ctx
