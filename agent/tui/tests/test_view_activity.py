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

`aggregate.RunState` carries no raw-event buffer of its own today (it folds
events into derived counters, by design — see aggregate.py's own
docstring). The Activity view is the one place in the cockpit that needs
the raw stream, so these tests attach a plain `events` list onto a real
`RunState` instance (`state_with`, below) — `RunState` is an unfrozen
dataclass with no `__slots__`, so this is an ordinary dynamic attribute, not
a monkeypatch of the class. `ActivityView` reads it via `getattr(state,
"events", None) or []`, so it degrades to "no rows" rather than raising if a
future caller passes a bare `RunState.empty()`.
"""
from __future__ import annotations

from amaterasu.agent.tui.aggregate import RunState
from amaterasu.agent.tui.views.activity import PAGE_LIMIT, ActivityView


def _ev(etype: str, *, host: str = "h.example.com", ts: str = "2026-10-23T10:00:00Z",
        detail: dict | None = None, agent_id: str | None = None) -> dict:
    ev = {"type": etype, "ts": ts, "host": host, "detail": detail or {"x": 1}}
    if agent_id:
        ev["agent_id"] = agent_id
    return ev


def state_with(types: list[str]) -> RunState:
    state = RunState.empty()
    state.events = [_ev(t) for t in types]
    return state


def state_with_100_events() -> RunState:
    state = RunState.empty()
    events = []
    for i in range(100):
        etype = "idor_probe" if i < 7 else "tool_run"
        events.append(_ev(etype, host=f"h{i}.example.com", detail={"i": i}))
    state.events = events
    return state


def state_with_19000_events() -> RunState:
    state = RunState.empty()
    state.events = [_ev("tool_run", host="h.example.com", detail={"i": i}) for i in range(19000)]
    return state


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
    line = v.render_lines()[0]
    spans = [s for s in line.spans if s.style]
    assert len(spans) >= 2  # the badge span + the highlight span


def test_color_is_confined_to_the_badge_span():
    """Would fail if a renderer colored the whole line: every non-badge
    character must carry no style when there is no active filter match."""
    v = ActivityView()
    v.update(state_with(["policy_deny"]))
    line = v.render_lines()[0]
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


def test_update_with_no_events_attribute_degrades_to_empty_not_raise():
    v = ActivityView()
    v.update(RunState.empty())
    assert v.visible_rows() == []
    assert v.filter_badge() == "[0/0]"
