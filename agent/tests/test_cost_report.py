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


def test_cost_report_aggregates_battery_scenario_counters():
    """T8 / Acceptance 5: the battery subsystem's per-host scenario counters
    (assembled/dropped/executed/never_sent/not_judgeable/budget) were written
    to events.jsonl with no reader anywhere -- fold them into the report this
    module already owns, summed across every host that ran."""
    events = [
        {"type": "subsystem", "detail": {
            "name": "battery", "confirmed": 0, "signals": 0, "cleared": 0, "staged": 0,
            "scenarios_assembled": 40, "scenarios_dropped_over_budget": 5,
            "scenarios_executed": 30, "scenarios_never_sent": 10,
            "budget": 100, "not_judgeable": 3}},
        {"type": "subsystem", "detail": {
            "name": "battery", "confirmed": 0, "signals": 0, "cleared": 0, "staged": 0,
            "scenarios_assembled": 20, "scenarios_dropped_over_budget": 0,
            "scenarios_executed": 20, "scenarios_never_sent": 0,
            "budget": 100, "not_judgeable": 1}},
    ]
    report = analyze_run(events)
    b = report["battery"]
    assert b["scenarios_assembled"] == 60
    assert b["scenarios_dropped_over_budget"] == 5
    assert b["scenarios_executed"] == 50
    assert b["scenarios_never_sent"] == 10
    assert b["not_judgeable"] == 4
    assert b["budget"] == 100
    text = _format(report)
    assert "assembled=60" in text
    assert "executed=50" in text
    assert "never_sent=10" in text


def test_cost_report_names_every_skipped_battery_host_and_reason():
    """T8 / Acceptance 5: a run summary must distinguish 'battery ran and
    found nothing' from 'the stage never ran' -- battery_skipped was loud in
    the event stream but had no run-summary reader. One line per reason,
    naming every skipped host."""
    events = [
        {"type": "battery_skipped", "host": "a.t.com", "detail": {"reason": "already-battered"}},
        {"type": "battery_skipped", "host": "b.t.com", "detail": {"reason": "already-battered"}},
        {"type": "battery_skipped", "host": "c.t.com", "detail": {"reason": "error"}},
    ]
    report = analyze_run(events)
    assert report["battery"]["skipped"] == {
        "already-battered": ["a.t.com", "b.t.com"],
        "error": ["c.t.com"],
    }
    text = _format(report)
    assert "already-battered" in text and "a.t.com" in text and "b.t.com" in text
    assert "error" in text and "c.t.com" in text


def test_cost_report_attributes_senior_consult_cost_via_agent_id():
    """orchestrator b46fb54 retired set_phase("senior"); the senior consult now runs
    with phase="hunt" and an agent_id prefixed "senior:". The dedicated senior-consult
    cost line (previously the cost_by_phase["senior"] row) must be keyed off that
    prefix instead of the retired phase, or it reads $0 forever while the cost hides
    inside the ambient "hunt" bucket."""
    events = [
        {"type": "llm_call", "phase": "hunt", "host": "a.x", "agent_id": "hunt:a.x:1",
         "detail": {"cost_usd": 0.05, "input_tokens": 200, "output_tokens": 40}},
        {"type": "llm_call", "phase": "hunt", "host": "a.x", "agent_id": "senior:a.x:1",
         "detail": {"cost_usd": 0.30, "input_tokens": 900, "output_tokens": 120,
                    "cache_hit_tokens": 100}},
    ]
    r = analyze_run(events)
    sc = r["senior_consult"]
    assert sc["calls"] == 1
    assert round(sc["cost_usd"], 4) == 0.30
    assert sc["input_tokens"] == 900
    assert sc["output_tokens"] == 120
    # the hunt bucket still carries ONLY the hunt lead's own call, not the senior one
    assert round(r["cost_by_phase"]["hunt"]["cost_usd"], 4) == 0.35  # phase sum unchanged
    text = _format(r)
    assert "senior consult" in text
    assert "$0.3000" in text


def test_cost_report_attributes_senior_consult_cost_via_role_detail():
    """Fallback marker: an event carrying detail.role=="senior" counts even without
    the agent_id prefix (the two markers are emitted together, but keying on either
    keeps the line robust to one being absent)."""
    events = [
        {"type": "llm_call", "phase": "hunt",
         "detail": {"cost_usd": 0.10, "role": "senior",
                    "input_tokens": 50, "output_tokens": 20}},
    ]
    r = analyze_run(events)
    assert r["senior_consult"]["calls"] == 1
    assert round(r["senior_consult"]["cost_usd"], 4) == 0.10


def test_cost_report_senior_line_absent_when_no_consult_ran():
    """No senior consult -> the dedicated line must not render (an empty $0 line reads
    as 'a consult ran and cost nothing', the opposite of 'none ran')."""
    events = [
        {"type": "llm_call", "phase": "hunt", "agent_id": "hunt:a.x:1",
         "detail": {"cost_usd": 0.05, "input_tokens": 100, "output_tokens": 10}},
    ]
    r = analyze_run(events)
    assert r["senior_consult"]["calls"] == 0
    assert "senior consult" not in _format(r)


def test_cost_report_battery_section_prints_even_when_nothing_was_sent():
    """Before T8, the battery section only printed when `sent` was truthy --
    a run where EVERY host was skipped (the stage never really ran) rendered
    byte-identical to a run where battery ran everywhere and found nothing.
    A skip alone must still surface the section."""
    events = [
        {"type": "battery_skipped", "host": "a.t.com", "detail": {"reason": "error"}},
    ]
    report = analyze_run(events)
    text = _format(report)
    assert "battery" in text.lower()
    assert "error" in text and "a.t.com" in text
