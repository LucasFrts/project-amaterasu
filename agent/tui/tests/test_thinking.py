"""Tests for the plain-language thinking-line composer."""
from __future__ import annotations

from amaterasu.agent.tui.thinking import compose_thinking


def test_reasoning_event_renders_now_and_next() -> None:
    events = [
        {
            "type": "reasoning",
            "detail": {
                "summary": "IDOR on /api/v2/user",
                "confidence": 0.6,
                "next_action": "idor",
            },
        }
    ]
    line = compose_thinking(events)
    assert "now:" in line
    assert "IDOR on /api/v2/user" in line
    assert "conf 0.6" in line
    assert "next: idor" in line


def test_tool_run_event_renders() -> None:
    events = [
        {"type": "tool_run", "host": "x", "detail": {"tool": "katana", "target": "https://x"}}
    ]
    line = compose_thinking(events)
    assert "katana" in line
    assert "x" in line


def test_fallback_to_phase_when_no_signal() -> None:
    line = compose_thinking([], phase="recon")
    assert "recon" in line


def test_fallback_to_idle_when_no_signal_and_no_phase() -> None:
    line = compose_thinking([])
    assert "idle" in line


def test_most_recent_wins() -> None:
    events = [
        {"type": "tool_run", "host": "x", "detail": {"tool": "katana", "target": "https://x"}},
        {
            "type": "reasoning",
            "detail": {"summary": "IDOR on /api/v2/user", "confidence": 0.6, "next_action": "idor"},
        },
    ]
    line = compose_thinking(events)
    assert "IDOR on /api/v2/user" in line
    assert "katana" not in line


def test_reasoning_event_missing_confidence_and_next_action() -> None:
    events = [{"type": "reasoning", "detail": {"summary": "poking around"}}]
    line = compose_thinking(events)
    assert "now:" in line
    assert "poking around" in line
    assert "conf" not in line
    assert "next:" not in line


def test_consult_event_renders() -> None:
    events = [{"type": "consult", "detail": {"reason": "blocked", "vuln_class": "ssrf"}}]
    line = compose_thinking(events)
    assert "now:" in line


def test_hypothesis_event_renders() -> None:
    events = [{"type": "hypothesis", "detail": {"vuln_class": "idor", "summary": "test idor"}}]
    line = compose_thinking(events)
    assert "now:" in line


def test_pivot_event_renders() -> None:
    events = [{"type": "pivot", "detail": {"reason": "dead end", "to": "other-host"}}]
    line = compose_thinking(events)
    assert "now:" in line


def test_host_abandoned_event_renders() -> None:
    events = [{"type": "host_abandoned", "host": "y", "detail": {"reason": "no surface"}}]
    line = compose_thinking(events)
    assert "now:" in line
    assert "y" in line


def test_unhandled_type_falls_back_to_phase() -> None:
    events = [{"type": "session_start", "detail": {}}]
    line = compose_thinking(events, phase="triage")
    assert "triage" in line
