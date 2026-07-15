"""Spec 5 Task 2 — run_hunt forwards dedicated/skill_budget to run_agent."""
from amaterasu.agent import hunt_runner


def test_run_hunt_forwards_dedicated_and_budget():
    seen = {}
    def fake_run_agent(role, body, in_scope, *, provider, model, max_turns,
                       vuln_class=None, thinking=None, dedicated=False, skill_budget=None):
        seen.update(dedicated=dedicated, skill_budget=skill_budget, vuln_class=vuln_class)
        return {"role": role, "raw": "{}", "data": {}, "turns_used": 1}
    hunt_runner.run_hunt(
        lambda carry: "body", ["h"], provider=object(), model="m",
        max_turns=5, lap_turns=10, compaction=False, vuln_class="sqli",
        dedicated=True, skill_budget=18000, run_agent=fake_run_agent)
    assert seen["dedicated"] is True
    assert seen["skill_budget"] == 18000
    assert seen["vuln_class"] == "sqli"
