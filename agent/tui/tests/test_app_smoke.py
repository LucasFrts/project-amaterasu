"""Smoke tests for the cockpit app + entry point.

Deliberately avoids driving the real Textual runtime (`App.run_test()`) —
see the task brief: a construction/compose-shaped test over the already-
tested pure modules gives the same confidence without any risk of hanging
the suite. `test_cockpit_app_constructs` instantiates `CockpitApp` itself
(cheap — Textual's `App.__init__` does not start any event loop or I/O) as
a direct check that app.py imports and wires cleanly.
"""
from __future__ import annotations

import json

from amaterasu.agent import config
from amaterasu.agent.tui.__main__ import main
from amaterasu.agent.tui.datasource import EventSource
from amaterasu.agent.tui.thinking import compose_thinking


def _seed_events(apex_dir, events):
    apex_dir.mkdir(parents=True, exist_ok=True)
    path = apex_dir / "events.jsonl"
    with path.open("w", encoding="utf-8") as f:
        for ev in events:
            f.write(json.dumps(ev) + "\n")
    return path


def test_main_missing_apex_exits_nonzero(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(config, "TARGETS_DIR", tmp_path)
    rc = main(["no-such-apex-xyz"])
    assert rc != 0
    out = capsys.readouterr().out
    assert "no run found" in out


def test_compose_thinking_over_polled_events_is_nonempty(tmp_path):
    apex_dir = tmp_path / "demo"
    events_path = _seed_events(apex_dir, [
        {"type": "session_start", "ts": "2026-10-20T00:00:00Z", "phase": "recon"},
        {"type": "tool_run", "ts": "2026-10-20T00:00:01Z", "host": "demo.example.com",
         "phase": "recon",
         "detail": {"tool": "httpx", "target": "demo.example.com", "exit": 0,
                     "result_ref": "evidence/tool_0.txt"}},
        {"type": "reasoning", "ts": "2026-10-20T00:00:02Z", "host": "demo.example.com",
         "phase": "triage",
         "detail": {"summary": "looking at auth flow", "confidence": 0.6}},
    ])

    source = EventSource(events_path)
    events = source.poll()
    assert len(events) == 3

    banner = compose_thinking(events, phase="triage")
    assert banner.strip()
    assert "looking at auth flow" in banner


def test_phase_strip_lists_config_phases():
    # The phase strip is built directly from config.PHASES — assert that
    # list is what app.py's strip renderer iterates over.
    from amaterasu.agent.tui.app import _fmt_phase_strip

    strip = _fmt_phase_strip(config.PHASES, config.PHASES[0])
    for phase in config.PHASES:
        assert phase in strip
    assert f"[{config.PHASES[0]}]" in strip


def test_cockpit_app_constructs(tmp_path):
    # Construction only — no event loop, no run_test(). Verifies app.py's
    # imports and __init__ wiring (EventSource, apex_dir resolution) work.
    from amaterasu.agent.tui.app import CockpitApp

    apex_dir = tmp_path / "demo"
    _seed_events(apex_dir, [{"type": "session_start", "ts": "2026-10-20T00:00:00Z"}])

    app = CockpitApp("demo", targets_dir=tmp_path)
    assert app.apex_dir == apex_dir
    assert app.events_path == apex_dir / "events.jsonl"


# --- TUI alert banner (authed-session automation §5, tier 3) -------------------
from amaterasu.agent.tui.app import _alert_message_for


def test_alert_message_for_critical_human_needed():
    msg = _alert_message_for([
        {"type": "human_needed", "host": "h.example.com",
         "detail": {"reason": "token_dead", "severity": "critical", "action": "run X"}},
    ])
    assert msg is not None and "token_dead" in msg


def test_alert_message_for_non_critical_human_needed_still_shows_banner():
    # Spec tier 3: non-critical alerts surface in the TUI even though they never page
    # the desktop. Only the desktop bar is critical-only; the banner is not.
    msg = _alert_message_for([
        {"type": "human_needed", "detail": {"reason": "x", "severity": "info"}},
    ])
    assert msg is not None and "x" in msg


def test_alert_message_for_finding():
    msg = _alert_message_for([
        {"type": "finding", "host": "h.example.com",
         "detail": {"vuln_class": "sqli", "severity": "critical"}},
    ])
    assert msg is not None and "sqli" in msg


def test_alert_message_for_routine_events_is_none():
    msg = _alert_message_for([
        {"type": "tool_run", "detail": {}},
        {"type": "phase_change", "detail": {}},
    ])
    assert msg is None


def test_alert_message_for_picks_last_alert_when_several():
    msg = _alert_message_for([
        {"type": "finding", "host": "a", "detail": {"vuln_class": "sqli"}},
        {"type": "finding", "host": "b", "detail": {"vuln_class": "ssrf"}},
    ])
    assert "ssrf" in msg


def test_status_hint_view_range_matches_the_real_view_count():
    """The "1-N vista" hint must track the real routing table (BINDINGS),
    never drift back into a stale count -- caught on review twice now:
    first "1-5 vista" shown with 6/7 views already wired, then "1-7
    vista" shown with an 8th numbered view (Health, key "8") already
    live. This re-derives the expected keys straight from `BINDINGS`
    independently of `app._numbered_view_bindings` (the function the hint
    itself is built from) -- comparing the hint to its OWN helper's
    output would pass no matter how far that helper's output drifts from
    the real routing table, which is exactly how the old `VIEW_KEYS`
    duplicate shipped broken."""
    import re

    from amaterasu.agent.tui.app import CockpitApp

    show_view_re = re.compile(r"show_view\('([^']+)'\)")
    numbered = {
        b.key for b in CockpitApp.BINDINGS
        if b.key.isdigit() and show_view_re.match(b.action)
    }
    n = len(numbered)
    assert numbered == {str(i) for i in range(1, n + 1)}, (
        "numbered show_view keys must be a contiguous 1..N run"
    )
    assert f"1-{n} vista" in CockpitApp._STATUS_HINTS
    assert f"1-{n} vista" in CockpitApp._STATUS_HINTS_NARROW
    assert f"1-{n} vista" in CockpitApp._STATUS_HINTS_CHAIN
