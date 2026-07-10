import pathlib
from amaterasu.agent import orchestrator
from amaterasu.agent.blackboard import Apex
from amaterasu.agent.memory.writer import NullMemoryWriter
from amaterasu.agent.provider import FakeProvider


def _res(out=""):
    return type("R", (), {"stdout": out})()


class _SpawnStrategist:
    """A fake strategist whose one reflection spawns a cross-host pending lead and
    boosts a class, so wiring can be asserted without an LLM."""
    def __init__(self):
        from amaterasu.agent.strategist import TargetTheory
        self._theory = TargetTheory.from_reply({
            "strategy": {"focus_class": "ssrf"},
            "next_leads": [{"host": "api.test.com", "url": "https://api.test.com/spawned",
                            "param": "u", "vuln_class": "ssrf"}]})
        self.applied = 0
    def reflect(self, host, sd_state, *, trigger, lead_key, app_fingerprint=""):
        self.applied += 1
        return self._theory
    def current_briefing(self):
        return ""
    @property
    def current_theory(self):
        return self._theory


def test_theory_spawn_lands_and_is_hunted(tmp_path):
    HOST, APEX, IN = "api.test.com", "test.com", ["*.test.com"]
    pre = Apex(tmp_path / APEX)
    pre.add_subdomain(HOST, live=True, tech=[], tier="core")
    pre.save()
    # Record every hunt URL the provider is asked about.
    seen = []
    class _Rec(FakeProvider):
        def complete(self, prompt, **kw):
            seen.append(prompt)
            return "```json\n[]\n```"
    seed = [{"url": f"https://{HOST}/", "param": "", "vuln_class": "ssrf", "impact_tier": 0}]
    orchestrator.run(
        APEX, in_scope=IN, base=tmp_path, provider=_Rec([]),
        runner_fn=lambda t, x: _res(), query_fn=lambda t: [], seed_surface=seed,
        phases=["hunt"], max_hunts=5, memory_writer=NullMemoryWriter(),
        strategist=_SpawnStrategist())
    hunt_prompts = [p for p in seen if "# ROLE: hunt\n" in p]
    assert any("/spawned" in p for p in hunt_prompts)   # the theory-spawned lead was hunted
