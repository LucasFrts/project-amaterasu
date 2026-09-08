"""Test budget telemetry aggregation in cost_report."""

import json

from amaterasu.agent import cost_report
from amaterasu.agent import orchestrator as O
from amaterasu.agent.provider import FakeProvider


def _events(tmp_path):
    return [json.loads(l) for l in
            (tmp_path / "t.com" / "events.jsonl").read_text().splitlines() if l.strip()]


def test_budget_alloc_is_emitted_per_host(tmp_path):
    def runner_fn(tool, target):
        class _R:
            stdout = "a.t.com\nb.t.com\n" if tool == "subfinder" else ""
        return _R()

    O.run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
          provider=FakeProvider([]), runner_fn=runner_fn, query_fn=lambda t: [],
          phases=["recon", "hunt"], max_hunts=10,
          reachability_send_fn=lambda m, u, h, b: {"status": 200, "headers": {}, "body": ""})

    allocs = [e for e in _events(tmp_path) if e["type"] == "budget_alloc"]
    assert {e["detail"]["host"] for e in allocs} == {"a.t.com", "b.t.com"}
    for e in allocs:
        assert e["detail"]["share"] >= 1
        assert "value" in e["detail"] and "reason" in e["detail"]


def test_budget_reclaim_is_emitted_when_quota_is_returned(tmp_path):
    def runner_fn(tool, target):
        class _R:
            stdout = "dead.t.com\nlive.t.com\n" if tool == "subfinder" else ""
        return _R()

    def send(method, url, headers, body):
        if "dead.t.com" in url:
            raise TimeoutError("connect timeout")
        return {"status": 200, "headers": {}, "body": ""}

    # Both hosts need at least one seeded worklist item — a host with neither
    # seeded surface nor a fingerprint is skipped before the reachability probe
    # even runs, so it can never be abandoned or reclaimed from.
    seed = [{"url": "https://dead.t.com/p0", "host": "dead.t.com", "param": "q",
             "vuln_class": "xss", "impact_tier": 1},
            {"url": "https://live.t.com/p0", "host": "live.t.com", "param": "q",
             "vuln_class": "xss", "impact_tier": 1}]

    O.run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
          provider=FakeProvider([]), runner_fn=runner_fn, query_fn=lambda t: [],
          seed_surface=seed, phases=["recon", "hunt"], max_hunts=10, always_on=False,
          reachability_send_fn=send)

    evs = _events(tmp_path)
    assert [e for e in evs if e["type"] == "budget_reclaim"]
    abandoned = [e for e in evs if e["type"] == "host_abandoned"]
    assert abandoned and abandoned[0]["detail"]["host"] == "dead.t.com"


def test_cost_report_summarizes_budget():
    events = [
        {"type": "budget_alloc", "detail": {"host": "a", "value": 5.0, "share": 4,
                                            "reason": "proportional"}},
        {"type": "budget_alloc", "detail": {"host": "b", "value": 2.0, "share": 2,
                                            "reason": "proportional"}},
        {"type": "budget_reclaim", "detail": {"from_host": "a", "amount": 3,
                                              "redistributed_to": ["b"]}},
        {"type": "host_abandoned", "detail": {"host": "a", "reason": "unreachable",
                                              "probe_status": "TimeoutError",
                                              "unused_budget": 3}},
    ]
    out = cost_report.analyze_run(events)
    assert out["budget"]["alloc"] == {"a": 4, "b": 2}
    assert out["budget"]["reclaimed"] == 3
    assert out["budget"]["abandoned"] == [{"host": "a", "reason": "unreachable"}]


def test_cost_report_budget_key_present_when_no_budget_events():
    out = cost_report.analyze_run([{"type": "llm_call", "detail": {"cost_usd": 1.0}}])
    assert out["budget"] == {"alloc": {}, "reclaimed": 0, "abandoned": []}
