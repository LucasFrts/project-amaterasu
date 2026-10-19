from amaterasu.agent import routing_gate as rg
from amaterasu.agent.personas import build_context
from amaterasu.agent.hunt_runner import run_hunt


def test_resolve_maps_business_logic_to_logic_hunt():
    r = rg.resolve("business-logic")
    assert r.persona == "logic_hunt"
    assert r.specialist is True


def test_other_classes_stay_hunt_persona():
    assert rg.resolve("ssrf").persona == "hunt"
    assert rg.resolve("").persona == "hunt"


def test_build_context_logic_hunt_inlines_business_logic_skill():
    ctx = build_context("logic_hunt", "business-logic")
    assert "AGENT PERSONA (logic_hunt)" in ctx
    assert "SKILL: business-logic" in ctx


def test_run_hunt_dispatches_with_given_role():
    seen = {}

    def fake_run_agent(role, body, in_scope, **kw):
        seen["role"] = role
        return {"role": role, "raw": "", "data": []}

    run_hunt(lambda carry: "body", ["h"], provider=None, model="m", max_turns=1,
             lap_turns=1, compaction=False, vuln_class="business-logic",
             role="logic_hunt", run_agent=fake_run_agent)
    assert seen["role"] == "logic_hunt"
