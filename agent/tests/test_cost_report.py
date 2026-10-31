from amaterasu.agent.cost_report import analyze_run, _format

EVENTS = [
    {"type": "llm_call", "phase": "hunt", "host": "a.x", "detail": {"cost_usd": 0.02, "input_tokens": 100, "output_tokens": 50, "num_turns": 6}},
    {"type": "llm_call", "phase": "triage", "host": "b.x", "detail": {"cost_usd": 0.01, "input_tokens": 40, "output_tokens": 10, "num_turns": 2}},
    {"type": "tool_call", "phase": "hunt", "host": "a.x", "detail": {"tool": "shell", "ok": True, "duration_ms": 120}},
    {"type": "tool_call", "phase": "hunt", "host": "a.x", "detail": {"tool": "shell", "ok": True, "duration_ms": 80}},
    {"type": "tool_run", "phase": "recon", "host": "a.x", "detail": {"tool": "subfinder", "duration_ms": 300}},
    {"type": "tool_run", "phase": "recon", "host": "a.x", "detail": {"tool": "subfinder", "duration_ms": 250}},
    {"type": "loop_detected", "phase": "hunt", "host": "a.x", "detail": {"reason": "consecutive_no_progress", "consecutive": 5}},
    {"type": "phase_change", "detail": {"new": "hunt"}},
    {"type": "phase_change", "detail": {"new": "hunt"}},
]


def test_analyze_run_aggregates():
    r = analyze_run(EVENTS)
    assert round(r["cost_by_phase"]["hunt"]["cost_usd"], 4) == 0.02
    assert r["cost_by_phase"]["hunt"]["input_tokens"] == 100
    assert r["tool_frequency"]["shell"]["count"] == 2
    assert r["tool_frequency"]["shell"]["duration_ms"] == 200
    assert r["tool_frequency"]["subfinder"]["count"] == 2
    assert r["tool_frequency"]["subfinder"]["duration_ms"] == 550
    assert len(r["loop_incidents"]) == 1
    assert r["phase_fanout"]["hunt"] == 2
    assert r["top_calls"][0]["detail"]["cost_usd"] == 0.02


def test_cost_report_shows_cache_pct():
    events = [
        {"type": "llm_call", "phase": "hunt", "host": "a.x",
         "detail": {"cost_usd": 0.02, "input_tokens": 100, "output_tokens": 50,
                    "num_turns": 6, "cache_hit_tokens": 80}},
    ]
    report = analyze_run(events)
    formatted = _format(report)
    assert "80%" in formatted or "80.0%" in formatted


def test_cost_report_folds_battery_escalations_into_the_battery_line():
    """T7 (slice-0 fix wave): orchestrator.count_battery_escalations() was a
    second, DEAD copy of this exact predicate -- this module already owned
    the inline version below and was the only place a human reads the
    number, so the standalone function was deleted (not wired) rather than
    kept as a second source of truth for one rule. This test is now the
    only coverage of the predicate."""
    events = [
        {"type": "battery_oracle", "detail": {"tier": "strong"}},
        {"type": "lead_escalated", "detail": {"reason": "battery_escalation"}},
        {"type": "lead_escalated", "detail": {"reason": "battery_escalation"}},
        {"type": "lead_escalated", "detail": {"reason": "capped"}},  # unrelated, must not count
    ]
    report = analyze_run(events)
    assert report["battery"]["escalations"] == 2
    formatted = _format(report)
    assert "escalations 2" in formatted
