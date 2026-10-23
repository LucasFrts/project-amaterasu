"""Mounted behavior of the Activity view: selection, incremental append and
eviction, scroll/selection survival, and the `/` filter's keyboard path.

Task 8 fix round 2. The first Activity view rendered one `Static` text blob:
it had no per-row selection, so the operator lost the ability to open a row's
evidence, and its filter had no keyboard path. It is an `OptionList` now, and
these tests pin the properties Task 7 and Task 8 established for it:
  - page-limited MOUNTED rows (a 19k log never becomes 19k options);
  - a refresh APPENDS new rows and EVICTS old ones from the front -- it never
    `clear_options()` + rebuilds -- so the highlighted row and the scroll
    offset survive;
  - `/` focuses the filter, typing filters incrementally, and `esc` backs out
    one layer at a time, slotted below the direct form and the roster overlay.
"""
from __future__ import annotations

import asyncio
import json
from pathlib import Path

from textual.app import App
from textual.widgets import ContentSwitcher, Input, OptionList, Static

from amaterasu.agent.tui.app import CockpitApp
from amaterasu.agent.tui.views.activity import _DESCRIBERS, PAGE_LIMIT, ActivityView

_TIMEOUT = 20
_TCSS = str(Path(__file__).resolve().parent.parent / "cockpit.tcss")


def _run(coro):
    return asyncio.run(asyncio.wait_for(coro, timeout=_TIMEOUT))


def _evs(n: int) -> list[dict]:
    return [
        {"type": "tool_run", "ts": "2026-10-23T10:00:00Z", "host": f"h{i}.example.com",
         "detail": {"tool": f"tool{i}", "target": f"h{i}.example.com", "exit": 0}}
        for i in range(n)
    ]


class _Host(App):
    """The view alone, with the real stylesheet, so the tests drive
    `update()` directly instead of going through the poll worker."""
    CSS_PATH = _TCSS

    def compose(self):
        yield ActivityView(id="activity-view")


async def _settle(pilot):
    await pilot.pause()
    await pilot.pause()


# -- incremental append / eviction (standalone view) -------------------------

def test_append_keeps_every_option_and_the_highlight():
    async def go():
        evs = _evs(13)
        async with _Host().run_test(size=(100, 20)) as pilot:
            view = pilot.app.query_one(ActivityView)
            ol = view.query_one("#activity-list", OptionList)
            view.update(evs[:10])
            await _settle(pilot)
            ol.highlighted = 3
            before = [ol.get_option_at_index(i) for i in range(10)]
            view.update(evs)
            await _settle(pilot)
            assert ol.option_count == 13
            assert all(ol.get_option_at_index(i) is before[i] for i in range(10))
            assert ol.highlighted == 3
            assert view.selected_row().raw is evs[3]

    _run(go())


def test_eviction_at_the_page_limit_keeps_the_same_row_selected():
    async def go():
        evs = _evs(PAGE_LIMIT + 3)
        async with _Host().run_test(size=(100, 20)) as pilot:
            view = pilot.app.query_one(ActivityView)
            ol = view.query_one("#activity-list", OptionList)
            view.update(evs[:PAGE_LIMIT])
            await _settle(pilot)
            ol.highlighted = 10
            survivor = ol.get_option_at_index(3)
            view.update(evs)  # 3 appended, 3 evicted from the front
            await _settle(pilot)
            assert ol.option_count == PAGE_LIMIT
            assert ol.get_option_at_index(0) is survivor  # old row 3, never rebuilt
            assert ol.highlighted == 7  # 10 - 3 evicted
            assert view.selected_row().raw is evs[10]  # still the same event

    _run(go())


def test_selection_is_dropped_not_misplaced_when_its_row_is_evicted():
    async def go():
        evs = _evs(PAGE_LIMIT + 3)
        async with _Host().run_test(size=(100, 20)) as pilot:
            view = pilot.app.query_one(ActivityView)
            ol = view.query_one("#activity-list", OptionList)
            view.update(evs[:PAGE_LIMIT])
            await _settle(pilot)
            ol.highlighted = 1
            view.update(evs)  # row 1 is among the 3 evicted
            await _settle(pilot)
            assert ol.highlighted is None
            assert view.selected_row() is None

    _run(go())


def test_a_refresh_never_clears_and_rebuilds_the_list(monkeypatch):
    """Would fail if `_sync_list` fell back to clear_options()+re-add on an
    ordinary refresh. A FILTER change is the documented exception (every
    row's highlight markup changes), so it is asserted to rebuild."""
    calls = []
    real = OptionList.clear_options

    def spy(self):
        calls.append(1)
        return real(self)

    monkeypatch.setattr(OptionList, "clear_options", spy)

    async def go():
        evs = _evs(PAGE_LIMIT + 5)
        async with _Host().run_test(size=(100, 20)) as pilot:
            view = pilot.app.query_one(ActivityView)
            view.update(evs[:20])
            await _settle(pilot)
            baseline = len(calls)
            view.update(evs[:30])
            view.update(evs[:PAGE_LIMIT + 5])  # appends AND evicts
            await _settle(pilot)
            assert len(calls) == baseline
            view.set_filter("tool1")
            await _settle(pilot)
            assert len(calls) > baseline

    _run(go())


def test_a_19k_event_log_mounts_at_most_page_limit_options():
    async def go():
        async with _Host().run_test(size=(100, 20)) as pilot:
            view = pilot.app.query_one(ActivityView)
            view.update(_evs(19000))
            await _settle(pilot)
            assert view.query_one("#activity-list", OptionList).option_count == PAGE_LIMIT

    _run(go())


def test_scroll_offset_holds_the_same_content_when_rows_are_evicted_above():
    async def go():
        evs = _evs(PAGE_LIMIT + 1)
        async with _Host().run_test(size=(100, 14)) as pilot:
            view = pilot.app.query_one(ActivityView)
            ol = view.query_one("#activity-list", OptionList)
            view.update(evs[:PAGE_LIMIT])
            await _settle(pilot)
            assert ol.max_scroll_y > 10
            ol.scroll_to(y=10, animate=False)
            await _settle(pilot)
            assert ol.scroll_y == 10
            view.update(evs)  # one row evicted from the top, one appended
            await _settle(pilot)
            assert ol.scroll_y == 9  # the content under the viewport did not move

    _run(go())


def test_view_follows_the_tail_only_when_it_was_already_at_the_bottom():
    async def go():
        evs = _evs(PAGE_LIMIT + 2)
        async with _Host().run_test(size=(100, 14)) as pilot:
            view = pilot.app.query_one(ActivityView)
            ol = view.query_one("#activity-list", OptionList)
            view.update(evs[:PAGE_LIMIT])
            await _settle(pilot)
            ol.scroll_end(animate=False)
            await _settle(pilot)
            view.update(evs[:PAGE_LIMIT + 1])
            await _settle(pilot)
            assert ol.scroll_y == ol.max_scroll_y  # was at the end -> stays at the end
            ol.scroll_to(y=0, animate=False)
            await _settle(pilot)
            view.update(evs)
            await _settle(pilot)
            assert ol.scroll_y == 0  # was reading from the top -> not yanked

    _run(go())


def test_footer_shows_the_literal_matched_over_loaded_badge():
    """`[7/100]` unescaped is parsed as a markup tag and silently vanishes."""
    async def go():
        evs = _evs(100)
        async with _Host().run_test(size=(100, 20)) as pilot:
            view = pilot.app.query_one(ActivityView)
            view.update(evs)
            view.set_filter("tool7")  # tool7, tool70..tool79 -> 11 matches
            await _settle(pilot)
            footer = str(view.query_one("#activity-footer", Static).render())
            assert "[11/100]" in footer

    _run(go())


def test_one_of_every_event_type_mounts_without_taking_the_view_down():
    """The mounted path (`_refresh_view` -> `_sync_list` -> OptionList): one
    row per describer plus an unmodelled type, all in a single update(). A
    bad style token raises out of `theme.badge()` right here, in the tick."""
    async def go():
        types = sorted(_DESCRIBERS) + ["type_with_no_dedicated_describer"]
        evs = [{"type": t, "ts": "2026-10-23T10:00:00Z", "host": "h.example.com",
                "detail": {}} for t in types]
        async with _Host().run_test(size=(100, 40)) as pilot:
            view = pilot.app.query_one(ActivityView)
            view.update(evs)
            await _settle(pilot)
            assert view.query_one("#activity-list", OptionList).option_count == len(types)

    _run(go())


# -- the filter's keyboard path (whole app) ------------------------------------

def _seed(tmp_path, events):
    apex = tmp_path / "demo"
    apex.mkdir(parents=True)
    (apex / "events.jsonl").write_text(
        "\n".join(json.dumps(e) for e in events) + "\n", encoding="utf-8")


def _app_events():
    return [
        {"type": "session_start", "ts": "2026-10-23T00:00:00Z", "phase": "hunt"},
        {"type": "tool_run", "ts": "2026-10-23T00:00:01Z", "host": "h.example.com",
         "phase": "hunt", "detail": {"tool": "httpx", "target": "h.example.com", "exit": 0}},
        {"type": "policy_deny", "ts": "2026-10-23T00:00:02Z", "host": "h.example.com",
         "phase": "hunt", "detail": {"reason": "out of scope"}},
    ]


def _typed(pilot, text):
    return pilot.press(*text)


def test_slash_focuses_the_filter_and_typing_filters_incrementally(tmp_path):
    _seed(tmp_path, _app_events())

    async def go():
        app = CockpitApp("demo", targets_dir=tmp_path)
        async with app.run_test() as pilot:
            await _settle(pilot)
            view = app.query_one(ActivityView)
            assert view.filter_badge() == "[3/3]"
            await pilot.press("slash")
            await pilot.pause()
            assert app.focused is app.query_one("#activity-filter", Input)
            await _typed(pilot, "polic")
            await pilot.pause()
            assert view.filter_badge() == "[1/3]"
            assert [r.type for r in view.visible_rows()] == ["policy_deny"]
            assert app.query_one("#activity-list", OptionList).option_count == 1
            assert "[1/3]" in str(app.query_one("#activity-footer", Static).render())

    _run(go())


def test_a_filter_matching_nothing_looks_dead_not_empty(tmp_path):
    _seed(tmp_path, _app_events())

    async def go():
        app = CockpitApp("demo", targets_dir=tmp_path)
        async with app.run_test() as pilot:
            await _settle(pilot)
            box = app.query_one("#activity-filter", Input)
            assert not box.has_class("input-empty")
            await pilot.press("slash")
            await _typed(pilot, "zzz")
            await pilot.pause()
            assert box.has_class("input-empty")
            assert "∅" in str(app.query_one("#activity-footer", Static).render())

    _run(go())


def test_esc_leaves_the_input_then_clears_the_filter_one_layer_per_press(tmp_path):
    _seed(tmp_path, _app_events())

    async def go():
        app = CockpitApp("demo", targets_dir=tmp_path)
        async with app.run_test() as pilot:
            await _settle(pilot)
            view = app.query_one(ActivityView)
            box = app.query_one("#activity-filter", Input)
            await pilot.press("slash")
            await _typed(pilot, "polic")
            await pilot.pause()
            await pilot.press("escape")
            await pilot.pause()
            assert app.focused is app.query_one("#activity-list", OptionList)
            assert box.value == "polic" and view.filter_badge() == "[1/3]"  # still applied
            await pilot.press("escape")
            await pilot.pause()
            assert box.value == "" and view.filter_badge() == "[3/3]"

    _run(go())


def test_esc_closes_the_roster_overlay_before_it_leaves_the_filter(tmp_path):
    _seed(tmp_path, _app_events())

    async def go():
        app = CockpitApp("demo", targets_dir=tmp_path)
        async with app.run_test(size=(50, 24)) as pilot:
            await _settle(pilot)
            box = app.query_one("#activity-filter", Input)
            overlay = app.query_one("#roster-overlay")
            await pilot.press("slash")
            await _typed(pilot, "polic")
            await pilot.press("tab")
            await pilot.pause()
            assert not overlay.has_class("hidden")
            await pilot.press("escape")
            await pilot.pause()
            assert overlay.has_class("hidden")  # layer 1 gone ...
            assert app.focused is box  # ... and only that one
            await pilot.press("escape")
            await pilot.pause()
            assert app.focused is app.query_one("#activity-list", OptionList)
            assert box.value == "polic"

    _run(go())


def test_esc_closes_the_direct_form_before_it_touches_the_filter(tmp_path):
    _seed(tmp_path, _app_events())

    async def go():
        app = CockpitApp("demo", targets_dir=tmp_path)
        async with app.run_test() as pilot:
            await _settle(pilot)
            box = app.query_one("#activity-filter", Input)
            form = app.query_one("#direct-form")
            await pilot.press("slash")
            await _typed(pilot, "polic")
            await pilot.press("escape")  # leave the input; filter stays applied
            await pilot.press("d")
            await pilot.pause()
            assert not form.has_class("hidden")
            await pilot.press("escape")
            await pilot.pause()
            assert form.has_class("hidden")
            assert box.value == "polic"  # the filter was not cleared by the same esc
            await pilot.press("escape")
            await pilot.pause()
            assert box.value == ""

    _run(go())


def test_slash_is_only_bound_while_the_activity_view_is_current(tmp_path):
    """`check_action` is the actual gate Textual consults before it will
    dispatch `/` to `action_focus_filter` at all -- tested directly rather
    than through ambient DOM focus, which a view switch can reassign for
    reasons that have nothing to do with this binding (Textual moves focus
    off a widget whose container just became non-current, to whatever's
    next in the focus chain) and would make this assertion noisy either way."""
    _seed(tmp_path, _app_events())

    async def go():
        app = CockpitApp("demo", targets_dir=tmp_path)
        async with app.run_test() as pilot:
            await _settle(pilot)
            assert app.check_action("focus_filter", ()) is True
            await pilot.press("2")
            await pilot.pause()
            assert app.query_one("#views", ContentSwitcher).current == "thinking-view"
            assert app.check_action("focus_filter", ()) is False

    _run(go())
