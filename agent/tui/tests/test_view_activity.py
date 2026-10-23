"""Tests for the Activity view.

Spec §6.1, Task 8. The defining fact this view exists to fix: the old
cockpit rendered 3 of 58 event types and silently dropped the rest. These
tests pin:
  - every event type in a state renders its own row (not a chosen few);
  - an event type with NO dedicated renderer still renders a readable row
    (the generic fallback), never vanishing;
  - the filter badge reports matched-over-loaded, not matched-over-the-
    full-19k-event-log;
  - a dead filter (zero matches) visibly looks dead (`input_empty` style);
  - a 19,000-event log never materializes more than `PAGE_LIMIT` rows for
    render, and the view says on screen when rows are hidden (page limit or
    filter), per the anti-pattern this plan keeps catching: a display that
    silently presents incomplete truth as complete.

`ActivityView.update()`/`.rows_for()` take the raw event list as an
explicit, required parameter (see the module docstring on why a defensive
`getattr` off some state object was rejected: it made a forgotten feed fail
silently, the exact "quiet run" confusion this cockpit exists to remove).
These helpers build that list directly — no `aggregate.RunState` involved,
since this view no longer depends on its shape.

The final test in this file (`test_events_reaching_the_app_appear_in_the_
activity_view_rows`) pins the production wiring itself: `CockpitApp` feeds
`ActivityView` a slice of its own raw event ring (`app.events`, built by
Task 7) on the visible-view tick -- the one path a unit test of
`ActivityView` alone can never cover, and the exact kind of "shipped,
tested, wired to nothing" gap CLAUDE.md's wiring checklist warns about.
"""
from __future__ import annotations

import asyncio
import json

import pytest

from amaterasu.agent.tui.app import CockpitApp
from amaterasu.agent.tui import theme
from amaterasu.agent.tui.views.activity import _DESCRIBERS, PAGE_LIMIT, ActivityView

_TIMEOUT = 15


def _run(coro):
    return asyncio.run(asyncio.wait_for(coro, timeout=_TIMEOUT))


def _seed(apex_dir, events):
    apex_dir.mkdir(parents=True, exist_ok=True)
    path = apex_dir / "events.jsonl"
    with path.open("w", encoding="utf-8") as f:
        for ev in events:
            f.write(json.dumps(ev) + "\n")
    return path


def _ev(etype: str, *, host: str = "h.example.com", ts: str = "2026-10-23T10:00:00Z",
        detail: dict | None = None, agent_id: str | None = None) -> dict:
    ev = {"type": etype, "ts": ts, "host": host, "detail": detail or {"x": 1}}
    if agent_id:
        ev["agent_id"] = agent_id
    return ev


def state_with(types: list[str]) -> list[dict]:
    return [_ev(t) for t in types]


def state_with_100_events() -> list[dict]:
    events = []
    for i in range(100):
        etype = "idor_probe" if i < 7 else "tool_run"
        events.append(_ev(etype, host=f"h{i}.example.com", detail={"i": i}))
    return events


def state_with_19000_events() -> list[dict]:
    return [_ev("tool_run", host="h.example.com", detail={"i": i}) for i in range(19000)]


# -- step 1: the brief's five tests, against the real API -------------------

def test_renders_event_types_beyond_the_old_three():
    rows = ActivityView().rows_for(state_with(["battery_oracle", "policy_deny", "hunt_verdict"]))
    assert {r.type for r in rows} == {"battery_oracle", "policy_deny", "hunt_verdict"}


def test_unknown_event_type_still_renders_a_row():
    rows = ActivityView().rows_for(state_with(["some_future_type"]))
    assert rows
    assert rows[0].type == "some_future_type"
    # The generic fallback must be readable, not a blank row: something from
    # the event's own detail payload must survive into the result column.
    assert "x=1" in rows[0].result


def test_filter_reports_matched_over_loaded():
    v = ActivityView()
    v.update(state_with_100_events())
    v.set_filter("idor")
    assert v.filter_badge() == "[7/100]"


def test_empty_filter_result_uses_input_empty_style():
    v = ActivityView()
    v.update(state_with_100_events())
    v.set_filter("zzzz-no-such-type")
    assert v.filter_style() == "input_empty"


def test_never_materializes_more_than_page_limit():
    v = ActivityView()
    v.update(state_with_19000_events())
    assert len(v.visible_rows()) <= PAGE_LIMIT
    assert PAGE_LIMIT == 50


# -- additional coverage: the recurring defects this plan keeps catching ----

def test_a_type_with_no_dedicated_renderer_does_not_use_the_generic_fallback_silently():
    """Would fail if the generic fallback were reverted to returning nothing:
    a type genuinely absent from the dedicated map must still produce a row
    whose badge text names the real event type, not a swallowed/blank one."""
    rows = ActivityView().rows_for(state_with(["crawl_depth_probe"]))
    assert rows[0].badge_glyph  # never colored without a glyph
    assert rows[0].type == "crawl_depth_probe"


def test_dedicated_renderers_cover_more_than_the_old_three_hardcoded_types():
    """Pins the floor the report must name honestly: more dedicated
    renderers than the old cockpit's tool_run/reasoning/finding trio."""
    from amaterasu.agent.tui.views.activity import _DESCRIBERS
    assert len(_DESCRIBERS) > 3
    assert "tool_run" in _DESCRIBERS and "finding" in _DESCRIBERS


def test_no_filter_shows_everything_up_to_the_ring_cap():
    v = ActivityView()
    v.update(state_with_100_events())
    assert v.filter_badge() == "[100/100]"


def test_hidden_rows_reported_when_page_limit_clips():
    """G1-style anti-silent-truncation: when the page limit hides rows, the
    view must say so (count), not just quietly show the last 50."""
    v = ActivityView()
    v.update(state_with_100_events())
    assert v.hidden_count() == 100 - PAGE_LIMIT


def test_hidden_count_zero_when_filter_narrows_below_page_limit():
    v = ActivityView()
    v.update(state_with_100_events())
    v.set_filter("idor")
    assert v.hidden_count() == 0


def test_filter_highlights_matched_substring_in_row_text():
    """Would fail if highlighting were dropped: the rendered line for a
    matching row must carry a non-empty style span over the matched text,
    distinct from (and in addition to) the badge's own color span."""
    v = ActivityView()
    v.update(state_with(["tool_run"]))
    v.set_filter("tool_run")
    line = v.line_texts()[0]
    spans = [s for s in line.spans if s.style]
    assert len(spans) >= 2  # the badge span + the highlight span


def test_color_is_confined_to_the_badge_span():
    """Would fail if a renderer colored the whole line: every non-badge
    character must carry no style when there is no active filter match."""
    v = ActivityView()
    v.update(state_with(["policy_deny"]))
    line = v.line_texts()[0]
    styled_spans = [s for s in line.spans if s.style]
    assert len(styled_spans) == 1
    start, end = styled_spans[0].start, styled_spans[0].end
    badge_text = line.plain[start:end]
    assert "policy_deny" in badge_text


def test_rows_for_is_a_pure_function_independent_of_update_state():
    """rows_for() must not depend on update() having been called first --
    it is the test seam used directly against a one-off state."""
    rows = ActivityView().rows_for(state_with(["finding"]))
    assert len(rows) == 1


def test_update_with_empty_events_list_renders_empty_not_raise():
    v = ActivityView()
    v.update([])
    assert v.visible_rows() == []
    assert v.filter_badge() == "[0/0]"


def test_a_caller_that_forgets_to_pass_events_fails_loudly():
    """The defensive-getattr design was rejected precisely because it let a
    caller that forgot to feed the view render nothing and report no
    error. `events` is a required positional parameter now -- a forgotten
    call site must raise immediately, not degrade silently."""
    with pytest.raises(TypeError):
        ActivityView().update()
    with pytest.raises(TypeError):
        ActivityView().rows_for()


# -- production wiring: app.py actually feeds this view -----------------

def test_events_reaching_the_app_appear_in_the_activity_view_rows(tmp_path):
    """Pins the real wiring, not just the view in isolation: an event the
    app tails off `events.jsonl` must show up in the mounted ActivityView's
    rows, both at initial mount (cold events) and after a live tick (a new
    line appended and picked up by a poll) -- the exact path a unit test of
    ActivityView alone cannot cover, and the one the coordinator flagged
    as the actual production gap (a view nobody feeds is not done)."""
    apex_dir = tmp_path / "demo"
    path = _seed(apex_dir, [
        {"type": "session_start", "ts": "2026-10-23T00:00:00Z", "phase": "hunt"},
        {"type": "tool_run", "ts": "2026-10-23T00:00:01Z", "host": "h.example.com",
         "phase": "hunt", "detail": {"tool": "httpx", "target": "h.example.com", "exit": 0}},
    ])

    async def go():
        app = CockpitApp("demo", targets_dir=tmp_path)
        async with app.run_test() as pilot:
            await pilot.pause()
            view = app.query_one("#activity-view", ActivityView)
            types_seen = {r.type for r in view.visible_rows()}
            assert "tool_run" in types_seen

            # A live tick: a brand-new event type (never one of the old
            # cockpit's hardcoded three) lands after mount and must reach
            # the view through the real poll path, not just the cold load.
            with path.open("a", encoding="utf-8") as f:
                f.write(json.dumps({
                    "type": "policy_deny", "ts": "2026-10-23T00:00:02Z",
                    "host": "h.example.com", "phase": "hunt",
                    "detail": {"reason": "out of scope"},
                }) + "\n")
            worker = app._poll()
            await worker.wait()
            await pilot.pause()

            types_seen = {r.type for r in view.visible_rows()}
            assert "policy_deny" in types_seen

    _run(go())


# -- every describer's style token is validated, not just the fixtures' six --
#
# `theme.badge()` RAISES on an unknown style name (deliberately: a typo must
# fail loudly in a test). In production that same raise would escape
# `_refresh_view()` inside the poll tick the first time the offending event
# type occurred -- and several types (loop_detected, human_needed,
# tool_degraded, llm_call_aborted) only fire when the run is in trouble. So
# every describer has to be run through the real badge path here. The
# parameter list is `_DESCRIBERS` itself, not a hand-kept list of keys: a
# describer added later is covered automatically.

_GENERIC_TYPE = "type_with_no_dedicated_describer"
_ALL_TYPES = sorted(_DESCRIBERS) + [_GENERIC_TYPE]
_PAYLOADS = {
    "empty detail": {},
    "hostile detail": {"cost_usd": None, "tier": None, "outcome": None,
                       "reason": "[bold]x[/] \\[y]", "new": None, "share": None},
}


@pytest.mark.parametrize("payload", list(_PAYLOADS), ids=list(_PAYLOADS))
@pytest.mark.parametrize("etype", _ALL_TYPES)
def test_every_describer_renders_through_the_real_badge_path(etype, payload):
    v = ActivityView()
    [row] = v.rows_for([_ev(etype, detail=dict(_PAYLOADS[payload]) or None)])
    assert row.badge_style in theme.STYLES  # the token itself, named in the failure
    assert row.badge_glyph  # never color without a glyph
    v.update([_ev(etype, detail=dict(_PAYLOADS[payload]) or None)])
    assert v.line_texts()[0].plain  # theme.badge() ran (raises on a bad token)
    assert v._markup_for(v.visible_rows()[0])  # and the markup path the screen uses


def test_the_parametrization_really_covers_every_describer():
    """Guards the guard: the list above must be derived from `_DESCRIBERS`
    (not a copy that can go stale), and must include the generic fallback."""
    assert set(_ALL_TYPES) == set(_DESCRIBERS) | {_GENERIC_TYPE}
    assert _GENERIC_TYPE not in _DESCRIBERS
