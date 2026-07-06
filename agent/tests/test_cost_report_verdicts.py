from amaterasu.agent.cost_report import analyze_run


def test_flags_leads_without_verdict_and_capped_progress():
    events = [
        {"type": "pivot", "host": "h", "detail": {"lead_key": "a", "found": 0}},
        {"type": "hunt_verdict", "host": "h",
         "detail": {"lead_key": "b", "outcome": "capped", "cut_reason": "budget_exhausted"}},
        {"type": "pivot", "host": "h", "detail": {"lead_key": "b", "found": 0}},
    ]
    out = analyze_run(events)
    # lead "a" was pivoted/closed but never got a hunt_verdict -> flagged
    assert out["leads_without_verdict"] == 1
    # lead "b" was capped while not stalled -> mid-investigation guillotine
    assert "b" in out["capped_mid_investigation"]
