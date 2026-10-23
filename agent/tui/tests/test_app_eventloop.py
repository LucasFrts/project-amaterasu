"""Bounded event-loop tests (Textual headless pilot) for the cockpit.

Each test is wrapped in asyncio.wait_for so it can never hang the suite.
These close the gap construction-only smoke tests missed: focus actually
landing in a hidden Input at mount (keys never reaching app bindings), and
`enter` on an Activity row opening the evidence file that row references
(the Activity feed is Task 8's `ActivityView`, an `OptionList` underneath;
the tests below drive it with the real keyboard, not by calling
`_open_evidence` directly).
"""
from __future__ import annotations

import asyncio
import json

from textual.widgets import ContentSwitcher, Input, Static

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


def _seed_two_tool_runs(tmp_path, second_ref="evidence/tool_1.txt"):
    apex = tmp_path / "demo"
    (apex / "evidence").mkdir(parents=True)
    (apex / "evidence" / "tool_0.txt").write_text("EVIDENCE-BODY-0", encoding="utf-8")
    (apex / "evidence" / "tool_1.txt").write_text("EVIDENCE-BODY-1", encoding="utf-8")
    events = [
        {"type": "session_start", "ts": "2026-10-20T00:00:00Z", "phase": "recon"},
        {"type": "tool_run", "ts": "2026-10-20T00:00:01Z", "host": "h.example.com",
         "phase": "recon", "detail": {"tool": "httpx", "target": "h.example.com", "exit": 0,
                                      "result_ref": "evidence/tool_0.txt"}},
        {"type": "tool_run", "ts": "2026-10-20T00:00:02Z", "host": "h.example.com",
         "phase": "recon", "detail": {"tool": "nuclei", "target": "h.example.com", "exit": 0,
                                      "result_ref": second_ref}},
    ]
    (apex / "events.jsonl").write_text(
        "\n".join(json.dumps(e) for e in events) + "\n", encoding="utf-8")


async def _select_row(app, pilot, index):
    """Highlight row `index` of the Activity list with the real keyboard
    (focus is on the list at mount; `down` from nothing lands on row 0)."""
    for _ in range(index + 1):
        await pilot.press("down")
    await pilot.pause()


def test_selecting_a_row_and_pressing_enter_opens_that_rows_evidence(tmp_path):
    """The capability the Static-rendered rewrite lost and this restores:
    select a row in the Activity feed, press enter, get THAT row's evidence.
    Two tool_runs with different evidence files, and the second is selected,
    so a view that opened 'the first ref' or 'the last ref' would fail."""
    _seed_two_tool_runs(tmp_path)

    async def go():
        app = CockpitApp("demo", targets_dir=tmp_path)
        async with app.run_test() as pilot:
            await pilot.pause()
            # rows: 0 session_start, 1 httpx tool_run, 2 nuclei tool_run
            await _select_row(app, pilot, 2)
            await pilot.press("enter")
            await pilot.pause()
            assert app.query_one("#views", ContentSwitcher).current == "thinking-view"
            assert "EVIDENCE-BODY-1" in str(app.query_one("#thinking-body", Static).render())

    _run(go())


def test_enter_on_a_row_without_evidence_says_so_and_stays_put(tmp_path):
    _seed_two_tool_runs(tmp_path)

    async def go():
        app = CockpitApp("demo", targets_dir=tmp_path)
        async with app.run_test() as pilot:
            await pilot.pause()
            await _select_row(app, pilot, 0)  # session_start: no result_ref
            await pilot.press("enter")
            await pilot.pause()
            assert app.query_one("#views", ContentSwitcher).current == "activity-view"
            banner = app.query_one("#error-banner", Static)
            assert not banner.has_class("hidden")
            assert "no evidence" in str(banner.render())

    _run(go())


def test_evidence_path_outside_apex_dir_is_refused(tmp_path):
    _seed_two_tool_runs(tmp_path, second_ref="../outside.txt")
    (tmp_path / "outside.txt").write_text("OUTSIDE-CONTENT", encoding="utf-8")

    async def go():
        app = CockpitApp("demo", targets_dir=tmp_path)
        async with app.run_test() as pilot:
            await pilot.pause()
            await _select_row(app, pilot, 2)
            await pilot.press("enter")
            await pilot.pause()
            banner = app.query_one("#error-banner", Static)
            assert "escapes" in str(banner.render()).lower()
            assert not banner.has_class("hidden")
            assert app.query_one("#views", ContentSwitcher).current == "activity-view"

    _run(go())


def test_empty_thinking_feed_is_portuguese_and_tense_neutral(tmp_path):
    """`_append_thinking`'s empty-feed placeholder used to be the English
    "(no reasoning events yet)" -- "yet" is the same future-implying word
    the missing-stage text was fixed to drop, in a pane that may be
    looking at a run that ended months ago. Forces the empty branch via
    a zero-capacity ring (a `reasoning` event arrives, but nothing
    survives into `_thinking_lines`) rather than guessing at a fixture
    that happens to leave it empty."""
    from collections import deque
    apex = tmp_path / "demo"
    apex.mkdir(parents=True)
    (apex / "events.jsonl").write_text(
        json.dumps({"type": "session_start", "ts": "2026-10-20T00:00:00Z",
                    "phase": "recon"}) + "\n",
        encoding="utf-8",
    )

    async def go():
        app = CockpitApp("demo", targets_dir=tmp_path)
        async with app.run_test() as pilot:
            await pilot.pause()
            app._thinking_lines = deque(maxlen=0)
            app._append_thinking([{"type": "reasoning", "ts": "2026-10-20T00:00:01Z",
                                   "host": "h.example.com", "detail": {"summary": "s"}}])
            body = str(app.query_one("#thinking-body", Static).render())
            assert body == "(nenhum evento de raciocínio registrado)"
            assert "yet" not in body
            assert body.isascii() is False

    _run(go())
