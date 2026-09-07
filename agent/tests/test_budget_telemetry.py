"""Test budget telemetry aggregation in cost_report."""

from amaterasu.agent import cost_report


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
