import pathlib
import tempfile

import pytest

from amaterasu.agent import orchestrator
from amaterasu.agent.memory.writer import NullMemoryWriter
from amaterasu.agent.provider import FakeProvider
from amaterasu.agent.blackboard import Apex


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


class _FakeStrategist:
    """Records reflect() calls; hands the hunter a fixed briefing."""
    def __init__(self):
        self.calls = []
        self.current_theory = None
    def reflect(self, host, sd_state, *, trigger, lead_key, app_fingerprint=""):
        self.calls.append((host, trigger, lead_key))
        return None
    def current_briefing(self):
        return "BRIEFING (from the Strategist): focus ssrf\n"
    def distill(self, *, confirmed_count, apex_host):
        return 0
    def direct_wave(self, host, sd_state, wave_results, *, budget):
        return None


def _res(out=""):
    return type("R", (), {"stdout": out})()


def test_hunt_body_renders_briefing_above_pull():
    body = orchestrator._hunt_body(
        {"url": "https://h/x", "vuln_class": "ssrf", "param": "u"},
        briefing="BRIEFING (from the Strategist): focus ssrf\n")
    assert "BRIEFING (from the Strategist): focus ssrf" in body
    assert body.index("BRIEFING") < body.index("mcp__memory__recall")   # above pull


def test_hunt_body_empty_briefing_is_unchanged():
    a = orchestrator._hunt_body({"url": "https://h/x", "vuln_class": "ssrf"})
    b = orchestrator._hunt_body({"url": "https://h/x", "vuln_class": "ssrf"}, briefing="")
    assert a == b


def test_strategist_fires_at_lead_close(tmp_path):
    HOST, APEX, IN_SCOPE = "api.test.com", "test.com", ["*.test.com"]
    pre = Apex(tmp_path / APEX)
    pre.add_subdomain(HOST, live=True, tech=[], tier="core")
    pre.save()
    fake = _FakeStrategist()
    seed = [{"url": f"https://{HOST}/", "param": "", "vuln_class": "ssrf", "impact_tier": 0}]
    orchestrator.run(
        APEX, in_scope=IN_SCOPE, base=tmp_path, provider=FakeProvider(['```json\n[]\n```']),
        runner_fn=lambda t, x: _res(), query_fn=lambda t: [], seed_surface=seed,
        phases=["hunt"], max_hunts=2, memory_writer=NullMemoryWriter(), strategist=fake)
    assert fake.calls                                   # fired at least once at lead close
    assert fake.calls[0][0] == HOST


def test_null_memory_writer_never_auto_builds_real_strategist(tmp_path, monkeypatch):
    """Regression (final-review Finding 1): --mock injects NullMemoryWriter, which
    is NOT None, so a naive `memory_writer is not None` guard auto-builds a REAL
    Strategist backed by REAL MemoryStore recall stores on the mock path. At lead
    close, reflect() -> recall() -> MemoryStore.search() would load the real
    embedder — violating the no-network/no-embed guarantee of --mock. No
    strategist is injected here, so the auto-build guard is exercised directly;
    tripping the embedder construction fails the test."""
    def _boom(*_a, **_k):
        raise AssertionError(
            "Embedder must not be constructed on the NullMemoryWriter (--mock) path")
    monkeypatch.setattr("amaterasu.rag.embed.Embedder", _boom)

    HOST, APEX, IN_SCOPE = "api.test.com", "test.com", ["*.test.com"]
    pre = Apex(tmp_path / APEX)
    pre.add_subdomain(HOST, live=True, tech=[], tier="core")
    pre.save()
    seed = [{"url": f"https://{HOST}/", "param": "", "vuln_class": "ssrf", "impact_tier": 0}]
    orchestrator.run(
        APEX, in_scope=IN_SCOPE, base=tmp_path, provider=FakeProvider(['```json\n[]\n```']),
        runner_fn=lambda t, x: _res(), query_fn=lambda t: [], seed_surface=seed,
        phases=["hunt"], max_hunts=2, memory_writer=NullMemoryWriter())
    # reaching here without the monkeypatched Embedder firing proves no real
    # Strategist / MemoryStore embed call happened on the NullMemoryWriter path.
