"""A run's post-mortem must say which tools were blind and how many executions
that cost. trip-focus retried four dead tools 322 times and the report was
silent about it."""
from amaterasu.agent.cost_report import health_section


def _degraded(tool, reason):
    return {"type": "tool_degraded", "phase": "fingerprint",
            "detail": {"tool": tool, "reason": reason, "detail": "x",
                       "disabled_for_run": True}}


def _run(tool, exit_code=0, stdout_bytes=0):
    return {"type": "tool_run", "phase": "fingerprint",
            "detail": {"tool": tool, "exit": exit_code,
                       "stdout_bytes": stdout_bytes, "ran": True}}


def test_reports_each_degraded_tool_with_its_reason():
    records = [_degraded("nuclei", "impossible_speed"),
               _degraded("gowitness", "binary_missing"), _run("nuclei")]
    text = "\n".join(health_section(records))
    assert "nuclei" in text and "impossible_speed" in text
    assert "gowitness" in text and "binary_missing" in text


def test_reports_the_gate_verdict_when_present():
    records = [{"type": "subsystem",
                "detail": {"name": "arsenal_health", "probed": 10, "degraded": 2,
                           "blocked": "gau", "gate_ok": False}}]
    text = "\n".join(health_section(records))
    assert "probed=10" in text and "degraded=2" in text and "gau" in text


def test_counts_executions_saved_by_disabling():
    # Two runs of a tool before it was judged, then the alarm: the report says
    # how many more were skipped.
    records = [_run("nuclei"), _run("nuclei"), _degraded("nuclei", "impossible_speed"),
               {"type": "tool_run", "phase": "fingerprint",
                "detail": {"tool": "nuclei", "exit": 123, "ran": False,
                           "stdout_bytes": 0}}]
    text = "\n".join(health_section(records))
    assert "skipped" in text.lower()


def test_a_clean_run_says_so_in_one_line():
    assert health_section([_run("httpx-fp", stdout_bytes=900)]) == \
        ["tool health: no degraded tools"]


def test_no_events_at_all_is_not_a_crash():
    assert health_section([]) == ["tool health: no degraded tools"]
