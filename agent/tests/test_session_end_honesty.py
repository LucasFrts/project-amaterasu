# agent/tests/test_session_end_honesty.py
from amaterasu.agent.telemetry import compute_health_from


def test_budget_exhausted_is_terminal_done():
    recs = [{"type": "session_end", "ts": "2026-07-06T00:00:00Z",
             "detail": {"reason": "budget_exhausted", "unhunted": 651}}]
    assert compute_health_from(recs) == "done"


def test_done_reason_still_done():
    recs = [{"type": "session_end", "ts": "2026-07-06T00:00:00Z",
             "detail": {"reason": "done", "unhunted": 0}}]
    assert compute_health_from(recs) == "done"
