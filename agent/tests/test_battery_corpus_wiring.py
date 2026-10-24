"""Task 7 (docs/superpowers/plans/2026-10-24-request-corpus-pipeline.md):
the battery consumes the corpus. `_corpus_endpoints` turns ranked corpus
items (Task 5's `rank_corpus` row shape) into endpoint dicts the battery can
act on directly; `_run_battery` builds one scenario per corpus item when a
corpus is given, and falls back to the existing `_battery_endpoints` +
`assemble()` surface path when it isn't. Every send -- corpus or surface --
is routed through the pacer when one is supplied."""

from amaterasu.agent import config
from amaterasu.agent import orchestrator as orch
from amaterasu.agent.blackboard import Apex


def _apex(tmp_path, host="h"):
    apex = Apex(tmp_path / "apex")
    apex.add_subdomain(host, live=True, tech=[])
    sd = apex.subdomain(host)
    sd.state["fingerprint"] = {"server": "nginx"}
    sd.save()
    return apex, apex.subdomain(host)


def _row(url, *, param, inject_at="param", vuln_class="generic", tier=2, content_type=None):
    """A Task 5 `rank_corpus` row, minus the real `RequestRecord` (a plain
    stand-in with just the attributes `_corpus_endpoints` reads)."""

    class _Rec:
        pass

    rec = _Rec()
    rec.url = url
    rec.method = "GET" if inject_at != "body" else "POST"
    rec.content_type = content_type
    rec.headers = {}
    return {"record": rec, "inject_at": inject_at, "param": param,
            "vuln_class": vuln_class, "tier": tier, "why": "test"}


def _benign(method, url, headers, body):
    return {"status": 404, "headers": {}, "body": "not found"}


class _SpyPacer:
    def __init__(self):
        self.acquired = 0
        self.hosts = []

    def acquire(self, host):
        self.acquired += 1
        self.hosts.append(host)
        return 0.0


def _captured_scenarios(monkeypatch):
    """Patch the executor's `run` so a test can inspect exactly what
    `_run_battery` assembled, without caring about oracle verdicts."""
    captured = {}

    def _fake_run(scenarios, *, send_fn, in_scope, max_scenarios=None, collaborator=None):
        captured["scenarios"] = list(scenarios)
        for sc in scenarios[: (max_scenarios or len(scenarios))]:
            send_fn(sc.method, sc.url, {}, None)
        return []

    monkeypatch.setattr("amaterasu.agent.battery.executor.run", _fake_run)
    return captured


def test_corpus_items_become_distinct_battery_scenarios(tmp_path, monkeypatch):
    captured = _captured_scenarios(monkeypatch)
    _, sd = _apex(tmp_path)
    corpus_items = [_row("http://h/a", param="id"), _row("http://h/a", param="q")]
    orch._run_battery(sd, base_url="http://h", in_scope=["h"], send_fn=_benign,
                      corpus_items=corpus_items)
    scenarios = captured["scenarios"]
    assert len({(s.url, s.param) for s in scenarios}) == 2


def test_a_body_injection_item_reaches_the_battery_as_inject_at_body(tmp_path, monkeypatch):
    captured = _captured_scenarios(monkeypatch)
    _, sd = _apex(tmp_path)
    corpus_items = [_row("http://h/u/edit", param="role", inject_at="body",
                         content_type="application/json")]
    orch._run_battery(sd, base_url="http://h", in_scope=["h"], send_fn=_benign,
                      corpus_items=corpus_items)
    scenarios = captured["scenarios"]
    assert any(s.inject_at == "body" for s in scenarios)


def test_no_corpus_falls_back_to_the_existing_surface_path(tmp_path):
    _, sd = _apex(tmp_path)
    eps = orch._battery_endpoints(sd, "http://h")
    assert eps == [{"method": "GET", "path": "/", "params": [], "url": "http://h"}]


def test_corpus_scenarios_respect_the_existing_per_host_budget(tmp_path, monkeypatch):
    captured = _captured_scenarios(monkeypatch)
    _, sd = _apex(tmp_path)
    corpus_items = [_row("http://h/a", param=f"p{i}") for i in range(config.BATTERY_SCENARIO_BUDGET + 50)]
    orch._run_battery(sd, base_url="http://h", in_scope=["h"], send_fn=_benign,
                      corpus_items=corpus_items)
    scenarios = captured["scenarios"]
    assert len(scenarios) <= config.BATTERY_SCENARIO_BUDGET


def test_every_battery_send_is_paced(tmp_path, monkeypatch):
    captured = _captured_scenarios(monkeypatch)
    _, sd = _apex(tmp_path)
    spy_pacer = _SpyPacer()
    corpus_items = [_row("http://h/a", param="id"), _row("http://h/a", param="q")]
    orch._run_battery(sd, base_url="http://h", in_scope=["h"], send_fn=_benign,
                      corpus_items=corpus_items, pacer=spy_pacer)
    scenarios = captured["scenarios"]
    assert spy_pacer.acquired >= len(scenarios)
