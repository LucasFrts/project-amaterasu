import pytest

from amaterasu.agent import orchestrator
from amaterasu.agent.blackboard import Apex
from amaterasu.agent.memory.writer import NullMemoryWriter
from amaterasu.agent.provider import FakeProvider


@pytest.fixture(autouse=True)
def _reachable_by_default(monkeypatch):
    """S0 (Task 3): the hunt loop fires a real GET (host_budget.probe_reachable)
    before a host's first lead, via replay_mod.build_send_fn() unless the run()
    call injects reachability_send_fn itself. This file's tests pre-seed
    apex.state["subdomains"] directly (Apex.add_subdomain) rather than through
    phases=["recon"], and run with no egress proxy up, so the real probe would
    fail-closed and abandon every host before any hunt runs. Default the probe to
    reachable everywhere; a test that wants to exercise unreachable behavior
    passes its own reachability_send_fn explicitly and this fixture no longer
    matters to it."""
    from amaterasu.agent import replay as replay_mod
    monkeypatch.setattr(
        replay_mod, "build_send_fn",
        lambda *a, **k: (lambda m, u, h, b: {"status": 200, "headers": {}, "body": ""}))


def _res(out=""):
    return type("R", (), {"stdout": out})()


class _SpawnStrategist:
    """A fake strategist whose reflection spawns a lead and boosts a class, so
    wiring can be asserted without an LLM. `spawn_host` selects whether the
    spawned lead targets the current host (push branch) or a different in-scope
    host (cross-host pending branch). `origin_host`, if set, restricts the
    spawning reflection to that host only — reflections from any other host return
    a no-spawn theory. This isolates the cross-host DRAIN path from a same-host
    re-push: the spawned lead can then only reach the target host via
    PendingLeads.drain, never via that host's own reflection."""
    def __init__(self, spawn_host="api.test.com", origin_host=None):
        from amaterasu.agent.strategist import TargetTheory
        self._origin_host = origin_host
        self._spawn_theory = TargetTheory.from_reply({
            "strategy": {"focus_class": "ssrf"},
            "next_leads": [{"host": spawn_host,
                            "url": f"https://{spawn_host}/spawned",
                            "param": "u", "vuln_class": "ssrf"}]})
        self._plain_theory = TargetTheory.from_reply({"strategy": {"focus_class": "ssrf"}})
        self.applied = 0
        self.current_theory = self._spawn_theory
    def reflect(self, host, sd_state, *, trigger, lead_key, app_fingerprint=""):
        self.applied += 1
        theory = self._spawn_theory \
            if (self._origin_host is None or host == self._origin_host) \
            else self._plain_theory
        self.current_theory = theory
        return theory
    def current_briefing(self):
        return ""
    def distill(self, *, confirmed_count, apex_host):
        return 0
    def direct_wave(self, host, sd_state, wave_results, *, budget):
        return None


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
        always_on=False,
        strategist=_SpawnStrategist())
    hunt_prompts = [p for p in seen if "# ROLE: hunt\n" in p]
    assert any("/spawned" in p for p in hunt_prompts)   # the theory-spawned lead was hunted


def test_cross_host_spawn_drains_and_is_hunted(tmp_path):
    """Proves the NEW cross-host path end-to-end: a reflection fired while hunting
    api.test.com spawns a lead for other.test.com -> apply_theory_effects routes it
    to PendingLeads (host != current_host) -> when the loop reaches other.test.com,
    pending.drain() pushes it into that host's worklist and it gets hunted."""
    APEX, IN = "test.com", ["*.test.com"]
    FIRST, SECOND = "api.test.com", "other.test.com"
    pre = Apex(tmp_path / APEX)
    pre.add_subdomain(FIRST, live=True, tech=[], tier="core")
    pre.add_subdomain(SECOND, live=True, tech=[], tier="core")
    # Give FIRST a fingerprint that yields a deterministic signal (rce CVE, conf 0.8)
    # so its _host_signal_score outranks SECOND (0) -> FIRST is hunted first, which
    # is where the reflection fires and spawns the cross-host lead for SECOND.
    pre.subdomain(FIRST).set_fingerprint({"server": {"cve": ["CVE-2024-0001"]}})
    pre.save()

    seen = []
    class _Rec(FakeProvider):
        def complete(self, prompt, **kw):
            seen.append(prompt)
            return "```json\n[]\n```"
    seed = [
        {"url": f"https://{FIRST}/", "host": FIRST, "param": "",
         "vuln_class": "ssrf", "impact_tier": 0},
        {"url": f"https://{SECOND}/", "host": SECOND, "param": "",
         "vuln_class": "ssrf", "impact_tier": 0},
    ]
    orchestrator.run(
        APEX, in_scope=IN, base=tmp_path, provider=_Rec([]),
        runner_fn=lambda t, x: _res(), query_fn=lambda t: [], seed_surface=seed,
        phases=["hunt"], max_hunts=5, memory_writer=NullMemoryWriter(),
        always_on=False,
        strategist=_SpawnStrategist(spawn_host=SECOND, origin_host=FIRST))

    hunt_prompts = [p for p in seen if "# ROLE: hunt\n" in p]
    # The spawned URL targets SECOND, a DIFFERENT host from where reflect fired,
    # so it can only have been hunted via PendingLeads.drain -> worklist.push.
    spawned = [i for i, p in enumerate(hunt_prompts) if "/spawned" in p]
    assert spawned, "cross-host spawned lead was never hunted (drain->push failed)"
    assert all(SECOND in hunt_prompts[i] for i in spawned)   # attributed to SECOND
    # Ordering holds: FIRST is hunted before the drained SECOND lead lands.
    first_idx = next(i for i, p in enumerate(hunt_prompts)
                     if f"https://{FIRST}/" in p and "/spawned" not in p)
    assert first_idx < spawned[0]   # FIRST hunted before the cross-host lead
