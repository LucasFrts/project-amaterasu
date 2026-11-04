"""Tests for the shell: Chrome, Roster, StatusBar + app.py's poll/breakpoint
wiring.

Spec §4, Task 7. The brief's own pseudocode (`Cockpit(state=...)`,
`screen.render_text()`) does not match real Textual APIs — the app class is
`CockpitApp` (pre-existing, kept for the 54 tests that already import it by
that name) and a mounted `Screen` has no `render_text()`. These tests cover
the same behaviors the pseudocode names, against the real API surface:
  - G1: a stalled agent is visible in the Roster without navigating.
  - The status bar's three-zone contract: center truncates, hints never do.
  - The phase strip truncates instead of overflowing.
  - The poll path never calls `telemetry.parse_events` / `cost_report.analyze_run`.
  - An empty run still names an action in the status bar (Review Focus 3).
  - A <40-column terminal shows the narrow message, not a squeezed layout
    (Review Focus 4).
"""
from __future__ import annotations

import asyncio
import json

from amaterasu.agent.tui.aggregate import RunState
from amaterasu.agent.tui.app import CockpitApp
from amaterasu.agent.tui.liveness import EntityState
from amaterasu.agent.tui.widgets.chrome import Chrome
from amaterasu.agent.tui.widgets.roster import Roster
from amaterasu.agent.tui.widgets.statusbar import StatusBar

TIMEOUT = 15


def _run(coro):
    return asyncio.run(asyncio.wait_for(coro, timeout=TIMEOUT))


def _seed(apex_dir, events):
    apex_dir.mkdir(parents=True, exist_ok=True)
    path = apex_dir / "events.jsonl"
    with path.open("w", encoding="utf-8") as f:
        for ev in events:
            f.write(json.dumps(ev) + "\n")
    return path


# --- G1: stalled agent visible in the roster without navigating -----------

def test_stalled_agent_visible_without_navigating(tmp_path):
    _seed(tmp_path / "demo", [
        {"type": "session_start", "ts": "2026-10-23T00:00:00Z", "phase": "hunt"},
        {"type": "agent_dispatch", "ts": "2026-10-23T00:00:00Z", "host": "www.example.com",
         "phase": "hunt", "detail": {"agent_id": "hunt:www:1"}},
        {"type": "tool_run", "ts": "2026-10-23T00:00:01Z", "host": "www.example.com",
         "agent_id": "hunt:www:1", "phase": "hunt",
         "detail": {"tool": "curl", "target": "www.example.com", "exit": 0}},
    ])

    async def go():
        app = CockpitApp("demo", targets_dir=tmp_path)
        async with app.run_test() as pilot:
            await pilot.pause()
            # The agent's last event was 840s ago (past hunt's 240s stall
            # threshold) -- force that without waiting for real time. The
            # host stays fresh so exactly one entity (the agent) is stalled.
            import time as _time
            app.state.hosts["www.example.com"].last_event_ts = _time.time()
            agent_ent = app.state.agents["hunt:www:1"]
            agent_ent.last_event_ts = _time.time() - 840
            app._refresh_roster()
            app._render_statusbar()

            roster_text = app.query_one(Roster).render_text()
            assert "■" in roster_text
            assert "hunt:www:1" in roster_text

            bar_text = app.query_one(StatusBar).render_text()
            assert "1 travado" in bar_text

    _run(go())


def test_roster_is_mounted_beside_content_not_behind_a_view_switch(tmp_path):
    # G1's whole point: the roster is not one of the ContentSwitcher views
    # the operator must press 1-5 to reach.
    _seed(tmp_path / "demo", [{"type": "session_start", "ts": "2026-10-23T00:00:00Z"}])

    async def go():
        app = CockpitApp("demo", targets_dir=tmp_path)
        async with app.run_test() as pilot:
            await pilot.pause()
            roster = app.query_one(Roster)
            assert roster.display is not False
            from textual.widgets import ContentSwitcher
            switcher = app.query_one("#views", ContentSwitcher)
            assert roster not in list(switcher.query(Roster))

    _run(go())


# --- StatusBar three-zone contract -----------------------------------------

def test_status_bar_truncates_center_before_hints():
    bar = StatusBar(width=60)
    bar.update(left="● hunting", center="x" * 200, right="? ajuda")
    text = bar.render_text()
    assert text.endswith("? ajuda")
    assert len(text) <= 60 + 1  # the ellipsis may push one char past width


def test_status_bar_never_drops_left_or_right_zones():
    bar = StatusBar(width=20)
    bar.update(left="● hunting", center="y" * 200, right="? ajuda")
    text = bar.render_text()
    assert text.startswith("● hunting")
    assert text.endswith("? ajuda")


# --- Chrome phase strip truncation ------------------------------------------

def test_phase_strip_truncates_instead_of_overflowing():
    assert len(Chrome(width=50).render_phase_strip()) <= 50


def test_phase_strip_fits_untruncated_at_a_generous_width():
    from amaterasu.agent import config
    strip = Chrome(width=1000).render_phase_strip()
    for phase in config.PHASES:
        assert phase in strip


# --- Poll path must not call the perf-regression functions -----------------

def test_poll_does_not_call_parse_events_or_analyze_run(tmp_path, monkeypatch):
    from amaterasu.agent import cost_report, telemetry

    def boom(*a, **k):
        raise AssertionError("poll path must not call this -- perf regression")

    apex_dir = tmp_path / "demo"
    path = _seed(apex_dir, [
        {"type": "session_start", "ts": "2026-10-23T00:00:00Z", "phase": "recon"},
        {"type": "tool_run", "ts": "2026-10-23T00:00:01Z", "host": "h.example.com",
         "phase": "recon", "detail": {"tool": "httpx", "target": "h.example.com", "exit": 0}},
    ])

    async def go():
        app = CockpitApp("demo", targets_dir=tmp_path)
        async with app.run_test() as pilot:
            await pilot.pause()
            # Patch only AFTER mount has settled. mount's own cold_fold is
            # ALLOWED to call parse_events/analyze_run -- the assertion that
            # matters is the *tick*, below. Patching before mount instead made
            # this a race: when cold_fold was still in flight as pilot.pause()
            # returned, it hit `boom` and failed a test whose own comment says
            # that call is fine (a rare flake under full-suite load).
            monkeypatch.setattr(telemetry, "parse_events", boom)
            monkeypatch.setattr(cost_report, "analyze_run", boom)
            # Append a new event after mount.
            with path.open("a", encoding="utf-8") as f:
                f.write(json.dumps({
                    "type": "tool_run", "ts": "2026-10-23T00:00:02Z",
                    "host": "h.example.com", "phase": "recon",
                    "detail": {"tool": "nuclei", "target": "h.example.com", "exit": 0},
                }) + "\n")
            worker = app._poll()
            await worker.wait()
            await pilot.pause()

    _run(go())


# --- Review Focus 3: empty run still names an action ------------------------

def test_empty_run_renders_named_action_not_blank(tmp_path):
    _seed(tmp_path / "demo", [])

    async def go():
        app = CockpitApp("demo", targets_dir=tmp_path)
        async with app.run_test() as pilot:
            await pilot.pause()
            text = app.query_one(StatusBar).render_text()
            assert text.strip()
            # The always-present "1-N vista" hint, N derived from the real
            # view count (not a literal -- see test_app_smoke.py's own
            # test_status_hint_view_range_matches_the_real_view_count).
            assert CockpitApp._VIEW_RANGE_HINT in text

    _run(go())


def test_run_state_empty_has_no_hosts_or_agents():
    state = RunState.empty()
    assert state.hosts == {} and state.agents == {} and state.event_count == 0


# --- Review Focus 4: a <40-column terminal shows the narrow message --------

def test_resize_below_forty_columns_shows_message(tmp_path):
    _seed(tmp_path / "demo", [{"type": "session_start", "ts": "2026-10-23T00:00:00Z"}])

    async def go():
        app = CockpitApp("demo", targets_dir=tmp_path)
        async with app.run_test(size=(30, 20)) as pilot:
            await pilot.pause()
            await pilot.pause()  # let the resize debounce timer fire
            assert app.screen.has_class("tiny")
            from textual.widgets import Static
            message = app.query_one("#message-only", Static)
            assert message.display is True
            assert "estreito" in str(message.render())

    _run(go())


def test_resize_to_a_wide_terminal_shows_the_roster_at_full_width(tmp_path):
    _seed(tmp_path / "demo", [{"type": "session_start", "ts": "2026-10-23T00:00:00Z"}])

    async def go():
        app = CockpitApp("demo", targets_dir=tmp_path)
        async with app.run_test(size=(150, 40)) as pilot:
            await pilot.pause()
            await pilot.pause()
            assert app.screen.has_class("wide")
            message = app.query_one("#message-only")
            assert message.display is False

    _run(go())


def test_wide_context_panel_never_shows_blank(tmp_path):
    """I8: at >140 columns the context panel used to be permanently
    reserved (40 columns + a border) and permanently empty -- nothing in
    this module populates it. It must stay hidden until something sets
    `_context_panel_text`, reclaiming those columns instead of showing a
    decorative empty border."""
    _seed(tmp_path / "demo", [{"type": "session_start", "ts": "2026-10-23T00:00:00Z"}])

    async def go():
        app = CockpitApp("demo", targets_dir=tmp_path)
        async with app.run_test(size=(150, 40)) as pilot:
            await pilot.pause()
            await pilot.pause()
            assert app.screen.has_class("wide")
            assert app.query_one("#context-panel").display is False

    _run(go())


# --- cockpit.tcss mounts cleanly (a TCSS syntax error must fail in CI) -----

def test_cockpit_tcss_mounts_without_error(tmp_path):
    _seed(tmp_path / "demo", [{"type": "session_start", "ts": "2026-10-23T00:00:00Z"}])

    async def go():
        app = CockpitApp("demo", targets_dir=tmp_path)
        async with app.run_test() as pilot:
            await pilot.pause()
            assert app.screen is not None

    _run(go())


# --- Incremental append loses nothing (Activity view) ---------------------

def test_activity_view_appends_without_losing_existing_items(tmp_path):
    """`#activity-view` is Task 8's `ActivityView` now, not a `ListView` --
    it has no per-row widgets to preserve the identity of (it renders one
    `Static` body, rebuilt each tick from a bounded ring, per `activity.py`'s
    own module docstring). The property this test originally pinned --
    "an append never drops an earlier row" -- still has to hold; it's just
    verified against the new model: both the original and the newly
    appended event must still be visible after a live poll picks up the
    new line."""
    from amaterasu.agent.tui.views.activity import ActivityView

    apex_dir = tmp_path / "demo"
    path = _seed(apex_dir, [
        {"type": "session_start", "ts": "2026-10-23T00:00:00Z", "phase": "recon"},
        {"type": "tool_run", "ts": "2026-10-23T00:00:01Z", "host": "h.example.com",
         "phase": "recon", "detail": {"tool": "httpx", "target": "h.example.com", "exit": 0}},
    ])

    async def go():
        app = CockpitApp("demo", targets_dir=tmp_path)
        async with app.run_test() as pilot:
            await pilot.pause()
            view = app.query_one("#activity-view", ActivityView)
            assert "httpx" in view.render_text()
            with path.open("a", encoding="utf-8") as f:
                f.write(json.dumps({
                    "type": "tool_run", "ts": "2026-10-23T00:00:02Z",
                    "host": "h.example.com", "phase": "recon",
                    "detail": {"tool": "nuclei", "target": "h.example.com", "exit": 0},
                }) + "\n")
            worker = app._poll()
            await worker.wait()
            await pilot.pause()
            text = view.render_text()
            assert "httpx" in text  # the original row survived the append
            assert "nuclei" in text  # the new row actually landed

    _run(go())


# --- narrow breakpoint: tab-toggled roster overlay --------------------------

def _seed_stalled(tmp_path):
    _seed(tmp_path / "demo", [
        {"type": "session_start", "ts": "2026-10-23T00:00:00Z", "phase": "hunt"},
        {"type": "agent_dispatch", "ts": "2026-10-23T00:00:00Z", "host": "www.example.com",
         "phase": "hunt", "detail": {"agent_id": "hunt:www:1"}},
    ])


def test_roster_reachable_via_tab_at_narrow_width(tmp_path):
    _seed_stalled(tmp_path)

    async def go():
        from textual.widgets import Static
        app = CockpitApp("demo", targets_dir=tmp_path)
        async with app.run_test(size=(50, 24)) as pilot:
            await pilot.pause(0.2)
            overlay = app.query_one("#roster-overlay")
            assert app.screen.has_class("narrow")
            assert overlay.has_class("hidden")
            # The hint is advertised here...
            assert "tab roster" in app.query_one(StatusBar).render_text()

            await pilot.press("tab")
            await pilot.pause()
            assert not overlay.has_class("hidden")
            assert "hunt:www:1" in str(app.query_one("#roster-overlay-body", Static).render())

            await pilot.press("tab")
            await pilot.pause()
            assert overlay.has_class("hidden")

            # esc closes an open overlay (direct form is closed).
            await pilot.press("tab")
            await pilot.press("escape")
            await pilot.pause()
            assert overlay.has_class("hidden")

    _run(go())


def test_resize_up_from_narrow_leaves_clean_layout(tmp_path):
    _seed_stalled(tmp_path)

    async def go():
        app = CockpitApp("demo", targets_dir=tmp_path)
        async with app.run_test(size=(50, 24)) as pilot:
            await pilot.pause(0.2)
            await pilot.press("tab")
            overlay = app.query_one("#roster-overlay")
            assert not overlay.has_class("hidden")

            await pilot.resize_terminal(120, 24)
            await pilot.pause(0.3)
            assert app.screen.has_class("full") and not app.screen.has_class("narrow")
            assert overlay.has_class("hidden")  # no stray overlay over the roster
            assert "tab roster" not in app.query_one(StatusBar).render_text()
            # tab is not hijacked where the roster is already inline.
            await pilot.press("tab")
            await pilot.pause()
            assert overlay.has_class("hidden")

    _run(go())


# --- Roster: pure hidden-row-count math -------------------------------------

def test_roster_hidden_row_count_pure_math():
    assert Roster.hidden_row_count(10, 5) == 5
    assert Roster.hidden_row_count(3, 5) == 0
    assert Roster.hidden_row_count(10, 0) == 0  # not yet laid out -- no claim


# --- Roster: stalled rows sort first within a section ------------------------

def test_stalled_entity_sorts_before_alphabetically_earlier_healthy_ones():
    now = 10_000.0
    agents = {
        "aaa-active": EntityState(kind="agent", id="aaa-active", phase="hunt",
                                   last_event_ts=now, last_event_type="tool_run"),
        "zzz-stalled": EntityState(kind="agent", id="zzz-stalled", phase="hunt",
                                    last_event_ts=now - 500, last_event_type="tool_run"),
    }
    state = RunState(agents=agents)
    roster = Roster()
    roster.update(state, now=now)
    text = roster.render_text()
    agents_section = text.split("AGENTS")[1]
    # "zzz-stalled" (alphabetically last) must still render before
    # "aaa-active" because it is the stalled one -- G1's ordering guarantee.
    assert agents_section.index("zzz-stalled") < agents_section.index("aaa-active")


# --- Roster: visible truncation indicator when more rows than fit ----------

def test_roster_shows_visible_truncation_indicator_when_overflowing(tmp_path):
    events = [{"type": "session_start", "ts": "2026-10-23T00:00:00Z", "phase": "hunt"}]
    for i in range(20):
        events.append({"type": "agent_dispatch", "ts": "2026-10-23T00:00:00Z",
                        "host": "www.example.com", "phase": "hunt",
                        "detail": {"agent_id": f"hunt:www:{i}"}})
    _seed(tmp_path / "demo", events)

    async def go():
        app = CockpitApp("demo", targets_dir=tmp_path)
        async with app.run_test(size=(80, 10)) as pilot:
            await pilot.pause(0.2)
            from textual.widgets import Static
            footer = app.query_one("#roster-footer", Static)
            text = str(footer.render())
            assert "…" in text and "linha" in text

    _run(go())


# --- Issue 2: direct form and roster overlay never both open ----------------

def test_opening_direct_form_force_closes_roster_overlay(tmp_path):
    _seed(tmp_path / "demo", [{"type": "session_start", "ts": "2026-10-23T00:00:00Z"}])

    async def go():
        app = CockpitApp("demo", targets_dir=tmp_path)
        async with app.run_test(size=(50, 24)) as pilot:
            await pilot.pause(0.2)
            overlay = app.query_one("#roster-overlay")
            form = app.query_one("#direct-form")

            await pilot.press("tab")
            await pilot.pause()
            assert not overlay.has_class("hidden")

            await pilot.press("d")
            await pilot.pause()
            assert not form.has_class("hidden")
            assert overlay.has_class("hidden")  # never both open at once

    _run(go())


# --- Issue 3: Hosts view re-evaluates liveness from elapsed time alone -----

def test_hosts_view_reflects_stall_with_no_new_events(tmp_path):
    _seed(tmp_path / "demo", [
        {"type": "session_start", "ts": "2026-10-23T00:00:00Z", "phase": "hunt"},
        {"type": "tool_run", "ts": "2026-10-23T00:00:01Z", "host": "www.example.com",
         "phase": "hunt", "detail": {"tool": "curl", "target": "www.example.com", "exit": 0}},
    ])

    async def go():
        from textual.widgets import DataTable
        app = CockpitApp("demo", targets_dir=tmp_path)
        async with app.run_test() as pilot:
            await pilot.pause()
            import time as _time
            app.state.hosts["www.example.com"].last_event_ts = _time.time()
            app.action_show_view("hosts-view")
            table = app.query_one("#hosts-view", DataTable)
            assert table.get_row_at(0)[2] == "ativo"

            # Push the host's last event far enough into the past to cross
            # hunt's stall threshold, with NO new events -- the Hosts view
            # must still re-evaluate liveness on the next tick purely from
            # elapsed time, the same way the Roster always does.
            import time as _time
            app.state.hosts["www.example.com"].last_event_ts = _time.time() - 500
            app._apply_poll_result([], [])
            assert table.get_row_at(0)[2] == "travado"

    _run(go())


# --- "Also fix": the comment's claimed coverage now actually exists --------

def test_roster_status_style_covers_every_liveness_status():
    from amaterasu.agent.tui import theme
    from amaterasu.agent.tui.liveness import GLYPHS
    from amaterasu.agent.tui.widgets.roster import _STYLE_FOR_STATUS

    assert set(_STYLE_FOR_STATUS) == set(GLYPHS)
    for style_name in _STYLE_FOR_STATUS.values():
        assert style_name in theme.STYLES


# --- switching views must not strand focus on a hidden Input ---------------
#
# Found during Task 9's review (Important #5): first framed as a Reasoning-
# view-specific bug and fixed only in that one branch of `action_show_view`.
# It is general. `ContentSwitcher.current` toggles `display` only; it does
# not touch the focus chain, so the widget that had focus before the switch
# (Activity's `#activity-list`, or `#activity-filter` once `/` has been
# pressed) blurs, and Textual's own focus-reassignment picks "the next
# focusable widget in DOM order" with no regard for `display: none` -- which
# on this screen is always `#activity-filter`. An `Input` then swallows
# every single-key binding ("1".."6", "p", "r", "d", "t", "[", "]", ...) as
# typed text. Reproduces with NO Reasoning view involved at all: switching
# straight to Hosts after mount (never touching `/` or Reasoning) already
# strands focus there.

def test_switching_to_hosts_does_not_strand_focus_on_the_activity_input(tmp_path):
    _seed(tmp_path / "demo", [
        {"type": "session_start", "ts": "2026-10-23T00:00:00Z", "phase": "hunt"},
    ])

    async def go():
        from textual.widgets import Input
        app = CockpitApp("demo", targets_dir=tmp_path)
        async with app.run_test() as pilot:
            await pilot.pause()
            await pilot.press("4")  # Hosts -- no Reasoning view, no "/" ever pressed
            await pilot.pause()
            assert app.query_one("#views").current == "hosts-view"
            assert not app.focused or app.focused.id != "activity-filter"

            calls = []
            import amaterasu.agent.tui.controls as controls
            original_pause = controls.pause
            controls.pause = lambda *a, **k: calls.append(1)
            try:
                await pilot.press("p")
                await pilot.pause()
            finally:
                controls.pause = original_pause
            assert calls, (
                "'p' must reach action_pause_run, not get typed into a "
                "hidden Activity filter Input"
            )
            assert app.query_one("#activity-filter", Input).value == ""
    _run(go())


def test_switching_view_action_directly_recovers_focus_even_from_the_filter(tmp_path):
    """Same quirk, confirmed at the `action_show_view` call site directly
    rather than through a keypress: calling it while the Activity filter
    legitimately has focus (e.g. after `/`) must still leave focus on the
    new view's own widget, not the (now hidden) filter. (A literal `"4"`
    keypress while the filter is focused is correctly consumed as filter
    TEXT by Textual's own Input -- that is intentional, not this bug --
    so this test drives the action directly, the same seam
    `action_show_view` tests elsewhere in this file already use.)"""
    _seed(tmp_path / "demo", [
        {"type": "session_start", "ts": "2026-10-23T00:00:00Z", "phase": "hunt"},
    ])

    async def go():
        from textual.widgets import DataTable
        app = CockpitApp("demo", targets_dir=tmp_path)
        async with app.run_test() as pilot:
            await pilot.pause()
            await pilot.press("slash")
            await pilot.pause()
            assert app.focused.id == "activity-filter"
            app.action_show_view("hosts-view")
            await pilot.pause()
            assert isinstance(app.focused, DataTable)
    _run(go())


# --- I7: snapshot wiring -----------------------------------------------------

def test_mount_writes_a_snapshot_a_second_attach_can_load(tmp_path):
    """I7: save_snapshot() previously had no production caller, so
    load_snapshot() always returned None and every attach paid the full
    cold fold. Mounting once must leave a snapshot file behind, and a
    SECOND app instance attached to the same apex must load from it
    (never raise, and read the same state) rather than cold-folding
    again."""
    from amaterasu.agent.tui.aggregate import Aggregator

    _seed(tmp_path / "demo", [
        {"type": "session_start", "ts": "2026-10-23T00:00:00Z", "phase": "hunt"},
        {"type": "agent_dispatch", "ts": "2026-10-23T00:00:00Z", "host": "www.example.com",
         "phase": "hunt", "detail": {"agent_id": "hunt:www:1"}},
    ])
    snap_path = Aggregator.snapshot_path("demo", targets_dir=tmp_path)

    async def go():
        app = CockpitApp("demo", targets_dir=tmp_path)
        async with app.run_test() as pilot:
            await pilot.pause()
            assert snap_path.exists()

        app2 = CockpitApp("demo", targets_dir=tmp_path)
        async with app2.run_test() as pilot2:
            await pilot2.pause()
            assert "www.example.com" in app2.state.hosts

    _run(go())


def test_full_history_reset_also_refreshes_the_snapshot(tmp_path):
    """I7: action_toggle_history ('h') does its own cold_fold -- the other
    exact 'cold fold with no apply() since' state save_snapshot requires
    -- and must refresh the snapshot too, not just the first mount. Pinned
    by CONTENT (a host present only in events added after the first
    mount), not by mtime -- a stale snapshot whose timestamp happens to
    update without the content changing would still be a lie."""
    from amaterasu.agent.tui.aggregate import Aggregator, load_snapshot

    apex_dir = tmp_path / "demo"
    _seed(apex_dir, [
        {"type": "session_start", "ts": "2026-10-23T00:00:00Z", "phase": "hunt"},
    ])
    snap_path = Aggregator.snapshot_path("demo", targets_dir=tmp_path)

    async def go():
        app = CockpitApp("demo", targets_dir=tmp_path)
        async with app.run_test() as pilot:
            await pilot.pause()
            assert snap_path.exists()
            loaded = load_snapshot("demo", targets_dir=tmp_path)
            assert "late.example.com" not in loaded.state.hosts

            with (apex_dir / "events.jsonl").open("a", encoding="utf-8") as f:
                f.write(json.dumps({
                    "type": "agent_dispatch", "ts": "2026-10-23T00:01:00Z",
                    "host": "late.example.com", "phase": "hunt",
                    "detail": {"agent_id": "hunt:late:1"},
                }) + "\n")

            await pilot.press("h")
            await pilot.pause()
            loaded_after = load_snapshot("demo", targets_dir=tmp_path)
            assert loaded_after is not None
            assert "late.example.com" in loaded_after.state.hosts

    _run(go())


# --- I9: chat answer counter survives an unreported cost and `h` ----------

def test_chat_answer_counter_survives_unreported_cost_and_full_history_reset(tmp_path):
    """I9: an answer with no reported cost (the common case under the
    default provider's local-ollama cheap tier) must still count as an
    answer, distinct from "no question asked yet" -- and `h` (full
    history, which builds a fresh Aggregator from scratch) must not
    silently reset that counter back to zero."""
    from amaterasu.agent.tui.chat import Answer

    _seed(tmp_path / "demo", [
        {"type": "session_start", "ts": "2026-10-23T00:00:00Z", "phase": "hunt"},
    ])

    async def go():
        app = CockpitApp("demo", targets_dir=tmp_path)
        async with app.run_test() as pilot:
            await pilot.pause()
            assert app.aggregator.state.cost.chat_answers == 0
            assert app.aggregator.state.cost.chat_cost_usd is None

            app._apply_chat_answer(0, Answer(text="ok", cost=None))
            await pilot.pause()
            assert app.aggregator.state.cost.chat_answers == 1
            assert app.aggregator.state.cost.chat_cost_usd is None

            await pilot.press("h")
            await pilot.pause()
            assert app.aggregator.state.cost.chat_answers == 1, \
                "h must not reset the chat answer counter"

    _run(go())


# --- I4: help overlay -------------------------------------------------------

def test_help_overlay_opens_and_lists_only_currently_enabled_keys(tmp_path):
    """`?` must open a list of bindings that actually works right now --
    never advertise a key that would then do nothing. `n` ("próx. lead")
    is only enabled while a decision chain is open, so with none open it
    must be absent; `q` ("Sair") is always enabled, so it must be
    present."""
    _seed(tmp_path / "demo", [
        {"type": "session_start", "ts": "2026-10-23T00:00:00Z", "phase": "hunt"},
    ])

    async def go():
        app = CockpitApp("demo", targets_dir=tmp_path)
        async with app.run_test() as pilot:
            await pilot.pause()
            assert "hidden" in app.query_one("#help-overlay").classes
            await pilot.press("question_mark")
            await pilot.pause()
            assert "hidden" not in app.query_one("#help-overlay").classes
            text = app.query_one("#help-overlay-body").content
            assert "q" in text and "Sair" in text
            assert "n  Próx. lead" not in text

    _run(go())


def test_help_overlay_is_the_topmost_esc_layer(tmp_path):
    """esc closes the help overlay WITHOUT touching any other layer's
    state -- opening/closing it must never interfere with, e.g., a
    pending confirm action."""
    from amaterasu.agent.tui.chat import ProposedAction

    _seed(tmp_path / "demo", [
        {"type": "session_start", "ts": "2026-10-23T00:00:00Z", "phase": "hunt"},
    ])

    async def go():
        app = CockpitApp("demo", targets_dir=tmp_path)
        async with app.run_test() as pilot:
            await pilot.pause()
            action = ProposedAction(kind="pause", target="demo", summary_pt="ok")
            app._open_confirm(action)
            await pilot.pause()
            assert "hidden" not in app.query_one("#confirm-modal").classes

            await pilot.press("question_mark")
            await pilot.pause()
            assert "hidden" not in app.query_one("#help-overlay").classes
            # The confirm card must stay exactly as it was underneath.
            assert "hidden" not in app.query_one("#confirm-modal").classes
            assert app._pending_action is action

            await pilot.press("escape")
            await pilot.pause()
            assert "hidden" in app.query_one("#help-overlay").classes
            # esc closed ONLY the help overlay -- the confirm card is
            # still pending, untouched.
            assert "hidden" not in app.query_one("#confirm-modal").classes
            assert app._pending_action is action

    _run(go())
