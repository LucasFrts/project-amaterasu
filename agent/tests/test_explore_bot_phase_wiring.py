"""explore_bot as a default orchestrator phase (Task 8).

Mirrors test_battery_phase.py's shape: a cheap, LLM-driven mini-bot phase that
must be default-on in config.PHASES and dispatched once per live subdomain
when active, without ever blocking the run if one host's exploration blows up.
"""
from amaterasu.agent.config import PHASES
from amaterasu.agent.orchestrator import run
from amaterasu.agent.blackboard import Apex
from amaterasu.agent.provider import FakeProvider


def test_explore_bot_is_a_default_phase():
    assert "explore_bot" in PHASES


def test_explore_bot_runs_after_battery_before_cve_analyst():
    assert PHASES.index("battery") < PHASES.index("explore_bot") < PHASES.index("cve_analyst")


def _seed_apex(tmp_path, apex_host="t.com", hosts=("api.t.com", "www.t.com")):
    apex = Apex(tmp_path / apex_host)
    for h in hosts:
        apex.add_subdomain(h, live=True, tech=[])
        # explore_bot is gated on liveness/fingerprint (same signal cve_analyst's
        # dispatch already uses) -- seed it so these dispatch-focused tests keep
        # exercising dispatch rather than exercising the gate.
        apex.subdomain(h).set_fingerprint({"server": {"tech": ["nginx"]}})
    apex.save()
    return apex


def test_orchestrator_dispatches_explore_bot_when_in_phases(tmp_path, monkeypatch):
    _seed_apex(tmp_path)
    calls = []

    def fake_explore_host(host, *, scope_gate, provider, sd, **kw):
        calls.append(host)
        return {"status": "completed", "surface_added": 0, "suspected_added": 0,
                "why": "ok"}

    monkeypatch.setattr(
        "amaterasu.agent.explore_bot.explore_host", fake_explore_host)

    provider = FakeProvider([])
    apex = run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
               provider=provider, runner_fn=lambda tool, target: None,
               query_fn=lambda t: [], phases=["explore_bot"])

    assert sorted(calls) == ["api.t.com", "www.t.com"]
    assert apex.state["phase"] == "explore_bot"


def test_orchestrator_skips_iiv_explore_battery_when_battery_off(tmp_path, monkeypatch):
    """Architect F3: `--battery off` must also disable the post-explore_bot
    IIV-only battery pass -- it sends the same live minimal-write POSTs
    through `battery.executor.run` as the phase-4 battery, so the flag's
    documented "no exploit-battery traffic" guarantee was defeated for the
    four IIV templates without this gate. explore_bot's OWN dispatch still
    runs (unaffected -- it is gated on the `explore_bot` phase token, not on
    `battery`); only the IIV-only sub-pass is skipped."""
    _seed_apex(tmp_path, hosts=("api.t.com",))
    explore_calls = []
    iiv_calls = []

    monkeypatch.setattr(
        "amaterasu.agent.explore_bot.explore_host",
        lambda host, *, scope_gate, provider, sd, **kw: (
            explore_calls.append(host),
            {"status": "completed", "surface_added": 0, "suspected_added": 0,
             "why": "ok"})[1])
    monkeypatch.setattr(
        "amaterasu.agent.orchestrator._phase_iiv_explore_battery",
        lambda rs: iiv_calls.append(1))

    provider = FakeProvider([])
    apex = run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
               provider=provider, runner_fn=lambda tool, target: None,
               query_fn=lambda t: [], phases=["explore_bot"], battery=False)

    assert explore_calls == ["api.t.com"]   # explore_bot itself still ran
    assert iiv_calls == []                  # the IIV-only pass did NOT
    assert apex is not None


def test_orchestrator_skips_explore_bot_when_not_in_phases(tmp_path, monkeypatch):
    _seed_apex(tmp_path)
    calls = []
    monkeypatch.setattr(
        "amaterasu.agent.explore_bot.explore_host",
        lambda *a, **k: calls.append(1))

    provider = FakeProvider([])
    run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
        provider=provider, runner_fn=lambda tool, target: None,
        query_fn=lambda t: [], phases=["recon"])

    assert calls == []


def test_orchestrator_explore_bot_one_bad_host_does_not_abort_run(tmp_path, monkeypatch):
    _seed_apex(tmp_path, hosts=("bad.t.com", "good.t.com"))
    calls = []

    def fake_explore_host(host, *, scope_gate, provider, sd, **kw):
        if host == "bad.t.com":
            raise RuntimeError("boom")
        calls.append(host)
        return {"status": "completed", "surface_added": 0, "suspected_added": 0,
                "why": "ok"}

    monkeypatch.setattr(
        "amaterasu.agent.explore_bot.explore_host", fake_explore_host)

    provider = FakeProvider([])
    apex = run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
               provider=provider, runner_fn=lambda tool, target: None,
               query_fn=lambda t: [], phases=["explore_bot"])

    assert calls == ["good.t.com"]       # bad host's exception swallowed, good host still ran
    assert apex is not None              # run() completed


def test_orchestrator_skips_explore_bot_for_host_with_no_fingerprint(tmp_path, monkeypatch):
    """No liveness/surface gate on explore_bot dispatch (Finding 2 of the final
    whole-branch review): the dispatch loop must skip a host with no fingerprint,
    same signal cve_analyst's dispatch already uses to skip a host, instead of
    unconditionally looping every subdomain."""
    apex = Apex(tmp_path / "t.com")
    apex.add_subdomain("has-fp.t.com", live=True, tech=[])
    apex.add_subdomain("no-fp.t.com", live=True, tech=[])
    apex.subdomain("has-fp.t.com").set_fingerprint({"server": {"tech": ["nginx"]}})
    apex.save()

    calls = []

    def fake_explore_host(host, *, scope_gate, provider, sd, **kw):
        calls.append(host)
        return {"status": "completed", "surface_added": 0, "suspected_added": 0,
                "why": "ok"}

    monkeypatch.setattr(
        "amaterasu.agent.explore_bot.explore_host", fake_explore_host)

    provider = FakeProvider([])
    run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
        provider=provider, runner_fn=lambda tool, target: None,
        query_fn=lambda t: [], phases=["explore_bot"])

    assert calls == ["has-fp.t.com"]


def test_explore_bot_uses_dedicated_hybrid_provider_with_alternate_fallback(tmp_path, monkeypatch):
    """Per the operator's decision (scoped to explore_bot, not pipeline-wide):
    explore_bot's own HybridProvider is constructed with alternate_fallback=True
    hardcoded, never reusing the run's shared `provider` object when that
    provider is a real (non-Fake) one."""
    _seed_apex(tmp_path, hosts=("api.t.com",))
    seen_providers = []

    def fake_explore_host(host, *, scope_gate, provider, sd, **kw):
        seen_providers.append(provider)
        return {"status": "completed", "surface_added": 0, "suspected_added": 0,
                "why": "ok"}

    monkeypatch.setattr(
        "amaterasu.agent.explore_bot.explore_host", fake_explore_host)

    captured_kwargs = {}

    class _FakeHybrid:
        def __init__(self, ds, *, base_url, model, alternate_fallback=False):
            captured_kwargs["alternate_fallback"] = alternate_fallback

    monkeypatch.setattr(
        "amaterasu.agent.ollama_provider.HybridProvider", _FakeHybrid)
    monkeypatch.setattr(
        "amaterasu.agent.deepseek.provider.DeepSeekProvider",
        lambda *a, **k: object())

    # A non-FakeProvider main provider, so the mock short-circuit doesn't apply
    # and the dedicated HybridProvider construction path is exercised.
    class _RealishProvider:
        event_log = None

    apex = run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
               provider=_RealishProvider(), runner_fn=lambda tool, target: None,
               query_fn=lambda t: [], phases=["explore_bot"])

    assert apex is not None
    assert captured_kwargs.get("alternate_fallback") is True
    assert len(seen_providers) == 1
    assert isinstance(seen_providers[0], _FakeHybrid)
