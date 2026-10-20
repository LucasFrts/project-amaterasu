"""Bounded event-loop tests (Textual headless pilot) for the cockpit.

Each test is wrapped in asyncio.wait_for so it can never hang the suite.
These close the gap construction-only smoke tests missed: focus actually
landing in a hidden Input at mount (keys never reaching app bindings), and
`enter` on an Activity row being consumed by ListView's own cursor-select
binding instead of opening the evidence file.
"""
from __future__ import annotations

import asyncio
import json

from textual.widgets import ContentSwitcher, Input, ListView, Static

from amaterasu.agent.tui.app import CockpitApp

TIMEOUT = 15


def _seed(tmp_path):
    apex = tmp_path / "demo"
    (apex / "evidence").mkdir(parents=True)
    (apex / "evidence" / "tool_0.txt").write_text("EVIDENCE-BODY-1", encoding="utf-8")
    events = [
        {"type": "session_start", "ts": "2026-10-20T00:00:00Z", "phase": "recon"},
        {"type": "tool_run", "ts": "2026-10-20T00:00:01Z", "host": "h.example.com",
         "phase": "recon",
         "detail": {"tool": "httpx", "target": "h.example.com", "exit": 0,
                    "result_ref": "evidence/tool_0.txt"}},
        {"type": "reasoning", "ts": "2026-10-20T00:00:02Z", "host": "h.example.com",
         "phase": "recon", "detail": {"summary": "probing"}},
    ]
    (apex / "events.jsonl").write_text(
        "\n".join(json.dumps(e) for e in events) + "\n", encoding="utf-8")
    return apex


def _run(coro):
    return asyncio.run(asyncio.wait_for(coro, timeout=TIMEOUT))


def test_mount_focus_not_in_hidden_input_and_number_key_switches(tmp_path):
    _seed(tmp_path)

    async def go():
        app = CockpitApp("demo", targets_dir=tmp_path)
        async with app.run_test() as pilot:
            await pilot.pause()
            # Headline bug 1: focus used to land in the hidden #direct-host
            # Input, which swallowed every printable key.
            assert not isinstance(app.focused, Input)
            await pilot.press("2")
            await pilot.pause()
            assert app.query_one("#views", ContentSwitcher).current == "thinking-view"
            assert app.query_one("#direct-host", Input).value == ""

    _run(go())


def test_d_reveals_direct_form_and_escape_returns_focus(tmp_path):
    _seed(tmp_path)

    async def go():
        app = CockpitApp("demo", targets_dir=tmp_path)
        async with app.run_test() as pilot:
            await pilot.pause()
            form = app.query_one("#direct-form")
            assert form.has_class("hidden")
            await pilot.press("d")
            await pilot.pause()
            assert not form.has_class("hidden")
            assert app.focused is app.query_one("#direct-host", Input)
            await pilot.press("escape")
            await pilot.pause()
            assert form.has_class("hidden")
            assert not isinstance(app.focused, Input)

    _run(go())


def test_selecting_activity_row_opens_evidence(tmp_path):
    _seed(tmp_path)

    async def go():
        app = CockpitApp("demo", targets_dir=tmp_path)
        async with app.run_test() as pilot:
            await pilot.pause()
            lv = app.query_one("#activity-view", ListView)
            assert len(lv) == 1
            # Headline bug 2: ListView's own binding consumes "enter" for
            # cursor-select before app-level open_evidence ever fires.
            lv.focus()
            lv.index = 0
            await pilot.press("enter")
            await pilot.pause()
            assert app.query_one("#views", ContentSwitcher).current == "thinking-view"
            body = app.query_one("#thinking-body", Static)
            assert "EVIDENCE-BODY-1" in str(body.render())

    _run(go())


def test_evidence_path_outside_apex_dir_is_refused(tmp_path):
    _seed(tmp_path)
    (tmp_path / "outside.txt").write_text("OUTSIDE-CONTENT", encoding="utf-8")

    async def go():
        app = CockpitApp("demo", targets_dir=tmp_path)
        async with app.run_test():
            app._activity_refs = ["../outside.txt"]
            app._open_evidence(0)
            banner = app.query_one("#error-banner", Static)
            assert "outside" in str(banner.render()).lower() \
                or "escapes" in str(banner.render()).lower()
            assert not banner.has_class("hidden")

    _run(go())
