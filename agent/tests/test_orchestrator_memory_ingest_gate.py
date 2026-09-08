"""Regression for slice-2 t3 review finding: the analyst->RunMemory ingest
must fire once per distinct (host, vuln_class) analyst computation (the
analyst_cache miss), not once per hunted lead that shares the same ac_key.
Two seed leads on the same host+vuln_class (different url/param, so both are
distinct worklist entries) should trigger analyst_mod.analyze once and
memory_writer.store.add once — not twice."""
import pytest

from amaterasu.agent.orchestrator import run
from amaterasu.agent.provider import FakeProvider


@pytest.fixture(autouse=True)
def _reachable_by_default(monkeypatch):
    """S0 (Task 3): the hunt loop fires a real GET (host_budget.probe_reachable)
    before a host's first lead, via replay_mod.build_send_fn() unless the run()
    call injects reachability_send_fn itself. This file's tests run with no
    egress proxy up, so the real probe would fail-closed and abandon every host
    before any hunt runs. Default the probe to reachable everywhere; a test that
    wants to exercise unreachable behavior passes its own reachability_send_fn
    explicitly and this fixture no longer matters to it."""
    from amaterasu.agent import replay as replay_mod
    monkeypatch.setattr(
        replay_mod, "build_send_fn",
        lambda *a, **k: (lambda m, u, h, b: {"status": 200, "headers": {}, "body": ""}))


class _Res:
    def __init__(self, out):
        self.stdout = out


class _Hit:
    ref = "writeup-1"
    source = "bbd"
    impact_tier = 1
    vuln_class = ["ssrf"]
    snippet = "ssrf via url param"


class _CountingStore:
    def __init__(self):
        self.add_calls = 0

    def add(self, records):
        self.add_calls += 1


class _CountingWriter:
    def __init__(self, store):
        self.store = store


@pytest.fixture(autouse=True)
def _no_cve_corpus(monkeypatch):
    monkeypatch.setattr("amaterasu.agent.cve_match.match_cves", lambda *a, **k: [])


def test_memory_ingest_fires_once_per_analyst_cache_miss(tmp_path, monkeypatch):
    store = _CountingStore()
    writer = _CountingWriter(store)
    monkeypatch.setattr("amaterasu.agent.orchestrator.build_run_memory",
                        lambda apex_dir, run_id: (store, writer))

    def runner_fn(tool, target):
        return _Res("api.t.com\n") if tool == "subfinder" else _Res("")

    analyze_calls = []
    import amaterasu.agent.analyst as analyst_mod
    real_analyze = analyst_mod.analyze

    def counting_analyze(*a, **k):
        analyze_calls.append(1)
        return real_analyze(*a, **k)
    monkeypatch.setattr(analyst_mod, "analyze", counting_analyze)

    # Two leads, same host + vuln_class, different url/param -> distinct
    # worklist keys, same analyst_cache ac_key = (host, vuln_class).
    seed = [
        {"url": "https://api.t.com/a", "param": "u", "vuln_class": "ssrf", "impact_tier": 0},
        {"url": "https://api.t.com/b", "param": "v", "vuln_class": "ssrf", "impact_tier": 0},
    ]
    provider = FakeProvider([
        'h ```json\n[]\n```',   # hunt lead 1 -> no candidate
        'h ```json\n[]\n```',   # hunt lead 2 -> no candidate
        'r ```json\n{}\n```',   # report
    ])
    run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
        provider=provider, runner_fn=runner_fn, query_fn=lambda t: [_Hit()],
        seed_surface=seed, phases=["recon", "hunt", "report"], max_hunts=5,
        always_on=False)

    assert len(analyze_calls) == 1        # analyst computed once for the shared ac_key
    assert store.add_calls == 1           # memory ingested once, not once per lead
