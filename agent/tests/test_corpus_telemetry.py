"""Task 8 (docs/superpowers/plans/2026-10-24-request-corpus-pipeline.md):
per-stage corpus telemetry. A reader of events.jsonl must be able to tell
what each stage of the harvest -> probe -> rank pipeline produced and
dropped, without parsing prose -- a stage that truncates silently is
indistinguishable from one that found nothing.

Drives the real `orchestrator._phase_battery(rs)` entry point (the same one
`test_battery_corpus_wiring.py` exercises) with a real `EventLog`, then reads
back the single "corpus" subsystem event's detail dict.
"""
import amaterasu.agent.config as config_mod
import amaterasu.agent.corpus_rank as corpus_rank_mod
from amaterasu.agent import orchestrator as orch
from amaterasu.agent.blackboard import Apex
from amaterasu.agent.telemetry import EventLog


def _apex(tmp_path, host="example.com"):
    apex = Apex(tmp_path / "apex")
    apex.add_subdomain(host, live=True, tech=[])
    sd = apex.subdomain(host)
    sd.state["fingerprint"] = {"server": "nginx"}
    sd.save()
    return apex, sd


class _AllowAllGate:
    def allows(self, url):
        return True


class _Res:
    def __init__(self, stdout=""):
        self.stdout = stdout


class _FakeRunState:
    """Minimal duck-typed stand-in for `orchestrator.RunState` -- same shape
    `test_battery_corpus_wiring.py` uses, plus a real `elog`."""

    def __init__(self, apex, *, runner_fn, send_fn, elog):
        self.apex = apex
        self.gate = _AllowAllGate()
        self.runner_fn = runner_fn
        self.in_scope = ["example.com"]
        self.elog = elog
        self.battery_send_fn = send_fn

    def set_phase(self, phase):
        pass


def _runner_fn(tool, target, **kwargs):
    # gau contributes three distinct endpoints, each with two query params
    # (six injection points total); katana and waybackurls run and find
    # nothing -- must still show up as 0, not be absent.
    if tool == "gau":
        return _Res(stdout=(
            "http://example.com/a?id=1&foo=2\n"
            "http://example.com/b?x=1&y=2\n"
            "http://example.com/c?p=1&q=2\n"
        ))
    return _Res(stdout="")


def _send_fn(method, url, headers, body):
    return {"status": 200, "headers": {}, "body": "ok"}


def _corpus_event_detail(tmp_path, *, monkeypatch, budget=None):
    # No real sleeping: a slow per-host/apex rate ceiling must never make
    # this test actually wait.
    monkeypatch.setattr(config_mod, "RATE_PER_HOST_RPS", 10_000.0)
    monkeypatch.setattr(config_mod, "RATE_PER_APEX_RPS", 10_000.0)
    if budget is not None:
        monkeypatch.setattr(corpus_rank_mod, "CORPUS_BUDGET_PER_HOST", budget)

    apex, _sd = _apex(tmp_path)
    elog = EventLog(tmp_path / "run")
    rs = _FakeRunState(apex, runner_fn=_runner_fn, send_fn=_send_fn, elog=elog)

    orch._phase_battery(rs)

    events = [__import__("json").loads(l) for l in
              (tmp_path / "run" / "events.jsonl").read_text().splitlines()]
    corpus_events = [e["detail"] for e in events
                      if e.get("type") == "subsystem" and e.get("detail", {}).get("name") == "corpus"]
    assert len(corpus_events) == 1, corpus_events
    return corpus_events[0]


def test_corpus_event_carries_every_stage_count(tmp_path, monkeypatch):
    ev = _corpus_event_detail(tmp_path, monkeypatch=monkeypatch)
    assert {"harvested", "by_source", "deduped", "probed", "live", "dead",
            "ranked", "by_bucket", "generic_tail", "dropped_over_budget"} <= set(ev)


def test_counts_are_nonzero_and_internally_consistent(tmp_path, monkeypatch):
    ev = _corpus_event_detail(tmp_path, monkeypatch=monkeypatch)
    assert ev["harvested"] >= ev["deduped"] >= ev["probed"] >= ev["live"] > 0
    assert ev["ranked"] > 0
    assert sum(ev["by_bucket"].values()) + ev["generic_tail"] >= ev["ranked"]


def test_a_tool_that_contributed_nothing_is_visible_as_zero_not_absent(tmp_path, monkeypatch):
    ev = _corpus_event_detail(tmp_path, monkeypatch=monkeypatch)
    assert ev["by_source"]["katana"] == 0


def test_dropped_over_budget_is_reported_when_the_corpus_exceeds_the_budget(tmp_path, monkeypatch):
    ev = _corpus_event_detail(tmp_path, monkeypatch=monkeypatch, budget=1)
    assert ev["dropped_over_budget"] > 0


def test_pacer_wait_time_is_reported(tmp_path, monkeypatch):
    ev = _corpus_event_detail(tmp_path, monkeypatch=monkeypatch)
    assert ev["paced_waits_s"] >= 0.0
