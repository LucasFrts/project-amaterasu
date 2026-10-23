"""Notification banners (Task 18, spec §10).

Exactly three triggers, aligned with `agent.notify`'s existing desktop
policy:

1. A CONFIRMED finding (`detail["confirmed"]` truthy) -- raises `Chrome`'s
   persistent alert banner, which stays up until the operator acknowledges
   it with `a` (`Chrome.acknowledge()`). An UNCONFIRMED candidate (the
   hunt-phase `finding` event with `detail={"confirmed": False}` --
   `aggregate.py::_h_finding` folds both shapes under the identical event
   type) must never raise it: the job produces many candidates and few
   confirmations, and notifying on candidates trains the operator to
   ignore the banner.
2. An entity entering `stalled` -- already rendered by the existing status
   bar stall count (`app.py::_render_statusbar`) and the Health view's
   `travados` section (`views/health.py`); this file adds the trigger
   tests the task brief asks for, proving the wiring, not new rendering
   code. Must read `run_ended`-aware: a finished job has no LIVE stalled
   entities, only history.
3. A `human_needed` record marked severity `critical` -- opens the
   credentials modal (the cockpit's existing actionable response to this
   exact alarm) rather than a one-line banner the next record overwrites.
   Never fires on a finished run, and never on a non-critical
   `human_needed` (matches `notify.should_desktop_notify`'s own
   severity=='critical' gate).

Chrome unit tests (`Chrome(width=N)`, unmounted -- the same posture
`widgets/chrome.py`'s own module docstring already documents as supported)
cover trigger #1 and its negative directly, with no Textual runtime
needed. Triggers #2 and #3 are proven against the real, composed
`CockpitApp` via `run_test()` (same pattern `test_e2e_render.py` uses) --
a "wiring" bug (shipped UI nothing feeds) cannot be caught by a pure-data
test of a view that was never wrong in isolation.
"""
from __future__ import annotations

import asyncio
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from textual.widgets import Static

from amaterasu.agent.tui.aggregate import RunState
from amaterasu.agent.tui.app import CockpitApp
from amaterasu.agent.tui.views.health import section as health_section
from amaterasu.agent.tui.widgets.chrome import Chrome
from amaterasu.agent.tui.widgets.statusbar import StatusBar

TIMEOUT = 15


def _run(coro):
    return asyncio.run(asyncio.wait_for(coro, timeout=TIMEOUT))


def _ts(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _write_events(apex_dir: Path, events: list[dict]) -> Path:
    apex_dir.mkdir(parents=True, exist_ok=True)
    path = apex_dir / "events.jsonl"
    with path.open("w", encoding="utf-8") as f:
        for ev in events:
            f.write(json.dumps(ev) + "\n")
    return path


# -- Trigger #1: confirmed finding -> persistent Chrome banner --------------
# (unit-level: Chrome's own `on_state`/`alert`/`acknowledge`, no app needed)

def test_confirmed_finding_alert_persists_until_acknowledged():
    chrome = Chrome(width=80)
    state = RunState(findings=[
        {"vuln_class": "sqli", "confirmed": True, "severity": "critical",
         "host": "a.example.com"},
    ])
    chrome.on_state(state)
    assert chrome.alert_visible

    # "state_with_more_events": re-folded with the SAME confirmed finding
    # and nothing new -- the banner must still be up, since it has not
    # been acknowledged.
    more_events_state = RunState(findings=list(state.findings), event_count=12)
    chrome.on_state(more_events_state)
    assert chrome.alert_visible

    chrome.acknowledge()
    assert not chrome.alert_visible


def test_acknowledged_banner_is_not_reraised_by_the_same_finding():
    """Correctness bar: an acknowledged banner stays acknowledged --
    re-folding the IDENTICAL confirmed finding on a later tick must not
    bring it back."""
    chrome = Chrome(width=80)
    state = RunState(findings=[{"confirmed": True, "host": "a.example.com"}])
    chrome.on_state(state)
    chrome.acknowledge()
    assert not chrome.alert_visible

    chrome.on_state(state)
    assert not chrome.alert_visible
    # A fresh RunState object holding an equal (not identical) findings
    # list must behave the same -- the comparison is by COUNT of confirmed
    # findings, not object identity.
    chrome.on_state(RunState(findings=list(state.findings)))
    assert not chrome.alert_visible


def test_new_confirmed_finding_after_ack_reraises_the_banner():
    """The mirror case: acknowledging must not permanently silence the
    banner for every finding that ever comes after."""
    chrome = Chrome(width=80)
    chrome.on_state(RunState(findings=[{"confirmed": True, "host": "a"}]))
    chrome.acknowledge()
    assert not chrome.alert_visible

    chrome.on_state(RunState(findings=[
        {"confirmed": True, "host": "a"},
        {"confirmed": True, "host": "b"},
    ]))
    assert chrome.alert_visible


def test_unconfirmed_candidate_does_not_alert():
    chrome = Chrome(width=80)
    state = RunState(findings=[
        {"vuln_class": "xss", "confirmed": False, "host": "b.example.com"},
    ])
    chrome.on_state(state)
    assert not chrome.alert_visible


def test_no_findings_at_all_does_not_alert():
    chrome = Chrome(width=80)
    chrome.on_state(RunState.empty())
    assert not chrome.alert_visible


def test_mixed_confirmed_and_unconfirmed_alerts_on_the_confirmed_one():
    chrome = Chrome(width=80)
    chrome.on_state(RunState(findings=[
        {"vuln_class": "xss", "confirmed": False, "host": "b"},
        {"vuln_class": "sqli", "confirmed": True, "host": "a"},
    ]))
    assert chrome.alert_visible


# -- Trigger #2: entity entering stalled -> status bar + Health view --------
# (real app -- proves the wiring, not just the pure-data render functions)

def test_entity_entering_stalled_updates_status_bar_count(tmp_path):
    now = datetime.now(timezone.utc)
    events = [
        {"type": "session_start", "ts": _ts(now - timedelta(seconds=90)),
         "phase": "fingerprint"},
        {"type": "phase_change", "ts": _ts(now - timedelta(seconds=90)),
         "phase": "fingerprint", "detail": {"new": "fingerprint"}},
        # No further event ever arrives for this host -- past
        # `fingerprint`'s 60s stall threshold (liveness.PHASE_THRESHOLDS),
        # it must read `stalled`. No `agent_id` on purpose: a real
        # `agent_dispatch` carries one, but a single real entity (this
        # host) is all this test needs -- adding an agent_id here would
        # touch a SECOND entity (the agents store) off the same event and
        # inflate the stall count to 2, past what the assertion below
        # pins.
        {"type": "agent_dispatch", "ts": _ts(now - timedelta(seconds=90)),
         "host": "stalled.example.com", "phase": "fingerprint"},
        # A second, recently-active host -- keeps the RUN ITSELF reading
        # live (run_ended is computed off the newest timestamp across ALL
        # entities), so only the first host reads stalled, never "the run
        # ended" (which would mask it -- see the negative test below).
        {"type": "tool_run", "ts": _ts(now - timedelta(seconds=2)),
         "host": "active.example.com", "phase": "hunt",
         "detail": {"tool": "httpx"}},
    ]
    apex_dir = tmp_path / "stall-demo"
    _write_events(apex_dir, events)

    async def go():
        app = CockpitApp("stall-demo", targets_dir=tmp_path)
        async with app.run_test(size=(120, 38)) as pilot:
            for _ in range(3):
                await pilot.pause()

            bar_text = app.query_one(StatusBar).render_text()
            assert "1 travado" in bar_text

            # Trigger #2 names BOTH surfaces: the status bar AND the
            # diagnostics (Health) view.
            travados = health_section("travados", app.state, run_ended=app._run_ended())
            assert "stalled.example.com" in travados.text
            assert "active.example.com" not in travados.text

    _run(go())


def test_finished_run_shows_no_stall_banner(tmp_path):
    """Negative, as carefully tested as the positive: a finished job has
    no LIVE stalled entities, only history -- the exact regression named
    in the brief (a banner saying the job ended while the roster/status
    bar still counted stalled entries)."""
    now = datetime.now(timezone.utc)
    old = now - timedelta(days=5)
    events = [
        {"type": "session_start", "ts": _ts(old), "phase": "fingerprint"},
        {"type": "agent_dispatch", "ts": _ts(old),
         "host": "stalled.example.com", "agent_id": "fingerprint:stalled:1",
         "phase": "fingerprint", "detail": {"agent_id": "fingerprint:stalled:1"}},
        {"type": "session_end", "ts": _ts(old + timedelta(seconds=30)),
         "detail": {"reason": "done"}},
    ]
    apex_dir = tmp_path / "ended-demo"
    _write_events(apex_dir, events)

    async def go():
        app = CockpitApp("ended-demo", targets_dir=tmp_path)
        async with app.run_test(size=(120, 38)) as pilot:
            for _ in range(3):
                await pilot.pause()

            bar_text = app.query_one(StatusBar).render_text()
            assert "travado" not in bar_text

            travados = health_section("travados", app.state, run_ended=app._run_ended())
            assert "stalled.example.com" not in travados.text

    _run(go())


# -- Trigger #3: critical human_needed -> modal, not a banner ---------------

def test_critical_human_needed_opens_modal_not_banner(tmp_path):
    now = datetime.now(timezone.utc)
    events = [
        {"type": "session_start", "ts": _ts(now - timedelta(seconds=10)),
         "phase": "hunt"},
        {"type": "agent_dispatch", "ts": _ts(now - timedelta(seconds=10)),
         "host": "a.example.com", "agent_id": "hunt:a:1", "phase": "hunt",
         "detail": {"agent_id": "hunt:a:1"}},
        {"type": "human_needed", "ts": _ts(now - timedelta(seconds=1)),
         "host": "a.example.com",
         "detail": {"reason": "token_dead", "severity": "critical", "action": "run X"}},
    ]
    apex_dir = tmp_path / "human-needed-demo"
    _write_events(apex_dir, events)

    async def go():
        app = CockpitApp("human-needed-demo", targets_dir=tmp_path)
        async with app.run_test(size=(120, 38)) as pilot:
            for _ in range(3):
                await pilot.pause()

            cred_modal = app.query_one("#cred-modal")
            assert "hidden" not in cred_modal.classes, "credentials modal did not open"

            # Never routed through the one-line banner -- that is the
            # exact defect (a transient line the next record overwrites)
            # this trigger replaces.
            chrome = app.query_one(Chrome)
            assert not chrome.alert_visible

    _run(go())


def test_noncritical_human_needed_does_not_open_modal(tmp_path):
    now = datetime.now(timezone.utc)
    events = [
        {"type": "session_start", "ts": _ts(now - timedelta(seconds=10)),
         "phase": "hunt"},
        {"type": "human_needed", "ts": _ts(now - timedelta(seconds=1)),
         "host": "a.example.com",
         "detail": {"reason": "fyi", "severity": "info", "action": "none"}},
    ]
    apex_dir = tmp_path / "info-needed-demo"
    _write_events(apex_dir, events)

    async def go():
        app = CockpitApp("info-needed-demo", targets_dir=tmp_path)
        async with app.run_test(size=(120, 38)) as pilot:
            for _ in range(3):
                await pilot.pause()

            cred_modal = app.query_one("#cred-modal")
            assert "hidden" in cred_modal.classes

    _run(go())


def test_critical_human_needed_on_ended_run_does_not_open_modal(tmp_path):
    """Nothing is actionable once the job has ended -- same `run_ended`
    discipline as trigger #2."""
    now = datetime.now(timezone.utc)
    old = now - timedelta(days=5)
    events = [
        {"type": "session_start", "ts": _ts(old), "phase": "hunt"},
        {"type": "human_needed", "ts": _ts(old + timedelta(seconds=1)),
         "host": "a.example.com",
         "detail": {"reason": "token_dead", "severity": "critical", "action": "run X"}},
        {"type": "session_end", "ts": _ts(old + timedelta(seconds=30)),
         "detail": {"reason": "done"}},
    ]
    apex_dir = tmp_path / "ended-human-needed-demo"
    _write_events(apex_dir, events)

    async def go():
        app = CockpitApp("ended-human-needed-demo", targets_dir=tmp_path)
        async with app.run_test(size=(120, 38)) as pilot:
            for _ in range(3):
                await pilot.pause()

            cred_modal = app.query_one("#cred-modal")
            assert "hidden" in cred_modal.classes

    _run(go())


# -- Cross-cutting: confirmed/unconfirmed finding through the real app ------

def test_unconfirmed_candidate_event_does_not_alert_in_real_app(tmp_path):
    now = datetime.now(timezone.utc)
    events = [
        {"type": "session_start", "ts": _ts(now - timedelta(seconds=10)),
         "phase": "hunt"},
        {"type": "finding", "ts": _ts(now - timedelta(seconds=1)),
         "host": "a.example.com",
         "detail": {"vuln_class": "xss", "confirmed": False}},
    ]
    apex_dir = tmp_path / "unconfirmed-demo"
    _write_events(apex_dir, events)

    async def go():
        app = CockpitApp("unconfirmed-demo", targets_dir=tmp_path)
        async with app.run_test(size=(120, 38)) as pilot:
            for _ in range(3):
                await pilot.pause()
            assert not app.query_one(Chrome).alert_visible

    _run(go())


def test_press_a_acknowledges_confirmed_finding_banner_in_real_app(tmp_path):
    """Wires `a` (`action_acknowledge_alert`) all the way through -- a real
    record must produce a real, dismissible banner, not just a passing
    unit test of `Chrome` in isolation."""
    now = datetime.now(timezone.utc)
    events = [
        {"type": "session_start", "ts": _ts(now - timedelta(seconds=10)),
         "phase": "hunt"},
        {"type": "finding", "ts": _ts(now - timedelta(seconds=1)),
         "host": "a.example.com",
         "detail": {"vuln_class": "sqli", "confirmed": True, "severity": "critical"}},
    ]
    apex_dir = tmp_path / "finding-demo"
    _write_events(apex_dir, events)

    async def go():
        app = CockpitApp("finding-demo", targets_dir=tmp_path)
        async with app.run_test(size=(120, 38)) as pilot:
            for _ in range(3):
                await pilot.pause()

            chrome = app.query_one(Chrome)
            assert chrome.alert_visible
            banner_text = str(chrome.query_one("#alert-banner", Static).render())
            assert "sqli" in banner_text

            await pilot.press("a")
            await pilot.pause()
            assert not chrome.alert_visible

    _run(go())


# -- Trigger #3 must not re-fire when history is re-folded (`h`) -------------

def _critical_events(now, with_ids: bool):
    crit = {"type": "human_needed", "ts": _ts(now - timedelta(seconds=1)),
            "host": "a.example.com",
            "detail": {"reason": "token_dead", "severity": "critical", "action": "run X"}}
    if with_ids:
        crit["id"] = "e7"
    return [
        {"type": "session_start", "ts": _ts(now - timedelta(seconds=10)), "phase": "hunt"},
        {"type": "tool_run", "ts": _ts(now - timedelta(seconds=2)),
         "host": "a.example.com", "phase": "hunt", "detail": {"tool": "httpx"}},
        crit,
    ]


def _h_does_not_reopen(tmp_path, with_ids: bool):
    apex = f"h-demo-{with_ids}"
    _write_events(tmp_path / apex, _critical_events(datetime.now(timezone.utc), with_ids))

    async def go():
        app = CockpitApp(apex, targets_dir=tmp_path)
        async with app.run_test(size=(120, 38)) as pilot:
            for _ in range(3):
                await pilot.pause()
            assert "hidden" not in app.query_one("#cred-modal").classes
            await pilot.press("escape")
            await pilot.pause()
            assert "hidden" in app.query_one("#cred-modal").classes

            # `h` rewinds the tail: the next poll returns the whole history.
            await pilot.press("h")
            for _ in range(4):
                await pilot.pause(0.4)
            assert any(e.get("type") == "human_needed" for e in app.events), (
                "history was not re-read; the test would pass vacuously")
            assert "hidden" in app.query_one("#cred-modal").classes

    _run(go())


def test_history_refold_does_not_reopen_handled_critical_modal(tmp_path):
    _h_does_not_reopen(tmp_path, with_ids=True)


def test_history_refold_does_not_reopen_modal_for_records_without_ids(tmp_path):
    _h_does_not_reopen(tmp_path, with_ids=False)


def test_new_critical_record_after_history_refold_still_opens_modal(tmp_path):
    path = _write_events(tmp_path / "h-new-demo",
                         _critical_events(datetime.now(timezone.utc), True))

    async def go():
        app = CockpitApp("h-new-demo", targets_dir=tmp_path)
        async with app.run_test(size=(120, 38)) as pilot:
            for _ in range(3):
                await pilot.pause()
            await pilot.press("escape")
            await pilot.press("h")
            for _ in range(3):
                await pilot.pause(0.4)
            assert "hidden" in app.query_one("#cred-modal").classes
            new = {"id": "e8", "type": "human_needed",
                   "ts": _ts(datetime.now(timezone.utc)), "host": "a.example.com",
                   "detail": {"reason": "captcha", "severity": "critical",
                              "action": "solve"}}
            with path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(new) + "\n")
            for _ in range(4):
                await pilot.pause(0.4)
            assert "hidden" not in app.query_one("#cred-modal").classes

    _run(go())
