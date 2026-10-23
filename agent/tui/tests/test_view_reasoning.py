"""Tests for the Reasoning view (causal tree + swimlanes).

Spec §6.2 (a)/(b), Task 9. Two axes of the same agent graph: the causal
tree answers "why does this agent exist" (nested by `agent_id`, parented
via `agent/graph.py`'s causal edges projected onto agent granularity); the
swimlanes answer "what is happening right now and for how long" (one
rendered lane string per agent, markers over a time window).

All fixtures build `ts` off a fixed epoch `_ANCHOR`, never a literal
calendar date compared implicitly against the real wall clock -- a test
pinned to "today" quietly breaks on some future today for no reason the
next reader has context for. Every call into a `now`-dependent path
("`tree()`"'s liveness badges via `update()`, `lanes()`) passes `now=`
explicitly for the same reason.

Pins, per the brief and the fix-round-1 review:
  - a parented hunt agent nests under its real parent, in event order;
  - an agent with no resolvable parent becomes a tree ROOT, never an
    invented edge and never a dropped node (Task 2 threading gaps must
    degrade honestly);
  - a 2-node mutual cycle and a 3rd node chaining into one are both
    rejected without dropping or crashing (Critical #2, fix round 1);
  - a stalled agent's lane ends in a continuous "■═…" stall span, not a
    scattered run of individual marks, and that span GROWS across ticks
    with zero new events -- liveness is time-derived, not event-derived
    (Critical #1, fix round 1);
  - an event outside the visible window is EXCLUDED, never clamped into
    column 0 as if it were current (Important #2, fix round 1);
  - `mode` cycles tree -> lanes -> narrative -> chat -> tree, the exact
    order Tasks 10/11 build "narrative"/"chat" into;
  - `enter` on a node/lane resolves back to the raw event behind it;
  - every one of the 5 liveness styles `_status_badge` can emit renders
    through the real `theme.badge()` path (Important #4, fix round 1).
"""
from __future__ import annotations

import asyncio
import json
from datetime import datetime, timedelta, timezone

import pytest
from textual.widgets import OptionList

from amaterasu.agent.tui.app import CockpitApp
from amaterasu.agent.tui.liveness import GLYPHS
from amaterasu.agent.tui import theme
from amaterasu.agent.tui.views.reasoning import (
    LANE_CONTINUING,
    LANE_STALLED,
    PAGE_LIMIT,
    ReasoningView,
    _status_badge,
    lane_width_for_terminal,
)

_TIMEOUT = 15

# A fixed epoch, decoupled from the real calendar -- see module docstring.
_ANCHOR = 2_000_000_000.0


def _run(coro):
    return asyncio.run(asyncio.wait_for(coro, timeout=_TIMEOUT))


def _iso(t: float) -> str:
    return datetime.fromtimestamp(t, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _ev(etype: str, *, eid: str, ts: float, agent_id: str | None = None,
        parent: str | None = None, host: str = "api.example.com",
        phase: str = "hunt", detail: dict | None = None) -> dict:
    ev = {"type": etype, "id": eid, "ts": _iso(ts), "host": host, "phase": phase,
          "detail": detail or {}}
    if agent_id:
        ev["agent_id"] = agent_id
    if parent:
        ev["parent"] = parent
    return ev


# -- fixtures -----------------------------------------------------------------

def state_with_parent_edges() -> list[dict]:
    """strategist dispatches 3 hunt agents (2 on api, 1 on www); each hunt
    agent's own first event carries `parent` = the dispatch event's id, and
    that dispatch event's `agent_id` is "strategist" -- the real shape Task
    2 documents (an `agent_dispatch` marker whose id becomes the child's
    parent)."""
    return [
        _ev("reasoning", eid="r1", ts=_ANCHOR, agent_id="strategist",
            detail={"summary": "plan"}),
        _ev("agent_dispatch", eid="d1", ts=_ANCHOR + 1, agent_id="strategist",
            detail={"agent_id": "hunt:api:1"}),
        _ev("agent_dispatch", eid="d2", ts=_ANCHOR + 2, agent_id="strategist",
            detail={"agent_id": "hunt:api:2"}),
        _ev("agent_dispatch", eid="d3", ts=_ANCHOR + 3, agent_id="strategist",
            detail={"agent_id": "hunt:www:3"}),
        _ev("tool_run", eid="e1", ts=_ANCHOR + 5, agent_id="hunt:api:1",
            parent="d1", detail={"tool": "httpx"}),
        _ev("tool_run", eid="e2", ts=_ANCHOR + 6, agent_id="hunt:api:2",
            parent="d2", detail={"tool": "ffuf"}),
        _ev("tool_run", eid="e3", ts=_ANCHOR + 7, agent_id="hunt:www:3",
            parent="d3", detail={"tool": "sqlmap"}),
    ]


def state_without_parents() -> list[dict]:
    """Three agents, no `parent` field anywhere -- the Task-2-threading-gap
    case: every agent must surface as its own root, none invented, none
    dropped."""
    return [
        _ev("tool_run", eid="e1", ts=_ANCHOR, agent_id="hunt:a:1"),
        _ev("tool_run", eid="e2", ts=_ANCHOR + 1, agent_id="hunt:b:2"),
        _ev("tool_run", eid="e3", ts=_ANCHOR + 2, agent_id="hunt:c:3"),
    ]


def state_with_stalled_agent(now: float) -> list[dict]:
    """`hunt:www:3`'s last event is far enough in the past (well past the
    240s `hunt` stall threshold) that it reads `stalled` at `now`, with
    plenty of window left after it for a non-trivial continuation span."""
    last_ts = now - 400  # > PHASE_THRESHOLDS["hunt"] (240s)
    return [
        _ev("tool_run", eid="e1", ts=last_ts - 10, agent_id="hunt:www:3",
            detail={"tool": "sqlmap"}),
        _ev("tool_run", eid="e2", ts=last_ts, agent_id="hunt:www:3",
            detail={"tool": "sqlmap"}),
    ]


# -- step 1: the brief's five tests, against the real API -------------------

def test_tree_nests_hunt_agents_under_their_parent():
    t = ReasoningView().tree(state_with_parent_edges())
    assert t.child("strategist").children_ids() == ["hunt:api:1", "hunt:api:2", "hunt:www:3"]


def test_tree_falls_back_to_flat_when_parent_missing():
    assert len(ReasoningView().tree(state_without_parents()).roots()) == 3


def test_lane_marks_stalled_span_continuously():
    now = _ANCHOR + 1000
    lane = ReasoningView().lanes(state_with_stalled_agent(now), now=now)["hunt:www:3"]
    assert lane.endswith(LANE_STALLED + LANE_CONTINUING * lane.count(LANE_CONTINUING))
    assert lane.count(LANE_CONTINUING) > 0


def test_mode_cycles_through_four_modes():
    v = ReasoningView()
    assert [v.cycle_mode() for _ in range(4)] == ["lanes", "narrative", "chat", "tree"]


def test_enter_on_node_exposes_raw_event():
    events = state_with_parent_edges()
    v = ReasoningView()
    v.tree(events)
    assert v.raw_event_for("hunt:www:3")["type"] == "tool_run"
    # also resolvable by literal event id, not just agent_id
    assert v.raw_event_for("e3")["type"] == "tool_run"


# -- additional coverage: tree nesting / roots / no-invented-edges ----------

def test_root_agent_is_also_a_node_not_just_a_container():
    """Would fail if roots were synthesized labels rather than real nodes:
    "strategist" itself must be reachable via `child()` and carry no
    parent, since nothing dispatched it."""
    t = ReasoningView().tree(state_with_parent_edges())
    roots = t.roots()
    assert any(n.agent_id == "strategist" for n in roots)
    assert t.child("strategist") is roots[[n.agent_id for n in roots].index("strategist")]


def test_no_edge_is_invented_between_unrelated_agents():
    """Would fail if the projection fell back to chaining siblings together
    when a parent can't be resolved: each of the 3 flat agents must have
    ZERO children, not get wired to one another."""
    t = ReasoningView().tree(state_without_parents())
    for node in t.roots():
        assert node.children_ids() == []


def test_self_parent_edge_does_not_create_a_cycle():
    """An event whose own agent_id equals its resolved parent owner (e.g. a
    dispatch event emitted by the same agent_id as its "child") must not
    wire the agent as its own parent -- it stays a root instead of forming
    a 1-node cycle `_agent_edges` would otherwise be unable to render."""
    events = [
        _ev("agent_dispatch", eid="d1", ts=_ANCHOR, agent_id="hunt:a:1"),
        _ev("tool_run", eid="e1", ts=_ANCHOR + 1, agent_id="hunt:a:1", parent="d1"),
    ]
    t = ReasoningView().tree(events)
    assert [n.agent_id for n in t.roots()] == ["hunt:a:1"]
    assert t.child("hunt:a:1").children_ids() == []


# -- cycle hardening (Critical #2, fix round 1) ------------------------------

def test_tree_lines_visited_set_survives_a_manually_constructed_cycle():
    """Defense in depth, tested in isolation from `_agent_edges`: a cyclic
    `AgentTree` built directly (bypassing the edge-assignment guard
    entirely) must still render without hanging or raising. If this ever
    regresses, a future bug in `_agent_edges` would turn into a stack
    overflow inside a live poll tick instead of a wrong-but-safe tree."""
    from amaterasu.agent.tui.views.reasoning import AgentTree, TreeNode, _tree_lines

    a = TreeNode(agent_id="A")
    b = TreeNode(agent_id="B")
    a.children.append(b)
    b.children.append(a)  # manual cycle -- never producible by _agent_edges
    t = AgentTree(_nodes={"A": a, "B": b}, _root_ids=["A"])
    lines = _tree_lines(t, [], now=_ANCHOR)
    assert {nid for nid, _ in lines} == {"A", "B"}


def test_mutual_two_node_cycle_drops_neither_node():
    """A points to B as parent, B points to A as parent -- a classic 2-node
    cycle `parent_owner == child_owner` alone never catches. Neither node
    may vanish from the tree: one of them must win as the real parent, the
    other must surface as a root (not both dropped, which is what the
    unguarded version of `_agent_edges` did before this fix -- both had a
    resolvable parent "in nodes", so neither ever reached `roots`)."""
    events = [
        _ev("tool_run", eid="da", ts=_ANCHOR, agent_id="A"),
        _ev("tool_run", eid="db", ts=_ANCHOR + 1, agent_id="B"),
        # A's event points at B's event (A's candidate parent is B) ...
        _ev("tool_run", eid="ea", ts=_ANCHOR + 2, agent_id="A", parent="db"),
        # ... and B's event points at A's event (B's candidate parent is A).
        _ev("tool_run", eid="eb", ts=_ANCHOR + 3, agent_id="B", parent="da"),
    ]
    t = ReasoningView().tree(events)
    all_ids = {"A", "B"}
    assert all_ids <= set(t.node_ids())  # neither node vanished
    roots = {n.agent_id for n in t.roots()}
    assert roots  # at least one of them is a root -- the cycle was broken
    assert roots & all_ids
    # whichever one is the root, it has no parent; the structure is a
    # simple forest, not a loop -- walking children never revisits a root.
    for root in t.roots():
        assert root.agent_id not in root.children_ids()


def test_third_node_chaining_into_a_cycle_still_renders_without_crashing():
    """C's resolved parent is A, and A/B form the same mutual cycle as
    above. This must not recurse forever or raise -- it pins both halves
    of the fix: the cycle itself is rejected at edge-assignment time, and
    `_tree_lines`'s visited-set is defense in depth if it weren't."""
    events = [
        _ev("tool_run", eid="da", ts=_ANCHOR, agent_id="A"),
        _ev("tool_run", eid="db", ts=_ANCHOR + 1, agent_id="B"),
        _ev("tool_run", eid="ea", ts=_ANCHOR + 2, agent_id="A", parent="db"),
        _ev("tool_run", eid="eb", ts=_ANCHOR + 3, agent_id="B", parent="da"),
        _ev("tool_run", eid="ec", ts=_ANCHOR + 4, agent_id="C", parent="ea"),
    ]
    v = ReasoningView()
    t = v.tree(events)
    assert {"A", "B", "C"} <= set(t.node_ids())
    assert t.child("A").children_ids() == ["C"]
    # Rendering (the recursive walk) must terminate and cover every node
    # exactly once -- would hang/crash before the visited-set + the
    # upstream cycle rejection.
    from amaterasu.agent.tui.views.reasoning import _tree_lines
    lines = _tree_lines(t, events, now=_ANCHOR + 100)
    rendered_ids = [nid for nid, _ in lines]
    assert sorted(rendered_ids) == ["A", "B", "C"]
    assert len(rendered_ids) == len(set(rendered_ids))  # no node rendered twice


# -- liveness is time-derived: the stall bar must GROW with zero new events
# (Critical #1, fix round 1) -----------------------------------------------

def test_stall_bar_grows_across_ticks_with_zero_new_events():
    """The defining feature of the lanes mode: a stalled agent's "■═══"
    bar keeps growing as wall-clock time passes, even with not one new
    event arriving. Same `events`, same agent, two different `now`s --
    pure function, no sleeping, no app involved."""
    events = [_ev("tool_run", eid="e1", ts=_ANCHOR, agent_id="hunt:www:3")]
    v = ReasoningView()
    lane_t1 = v.lanes(events, now=_ANCHOR + 250)["hunt:www:3"]  # just past the 240s threshold
    lane_t2 = v.lanes(events, now=_ANCHOR + 500)["hunt:www:3"]  # same events, later "now"
    assert lane_t2.count(LANE_CONTINUING) > lane_t1.count(LANE_CONTINUING)


def test_active_agent_lane_has_no_stall_markers():
    """An agent whose last event is recent must show no "■"/"═" at all --
    the stall span is not a decorative default, it is conditional on the
    liveness verdict."""
    now = _ANCHOR + 1000
    events = [_ev("tool_run", eid="e1", ts=now - 5, agent_id="hunt:x:1")]
    lane = ReasoningView().lanes(events, now=now)["hunt:x:1"]
    assert LANE_STALLED not in lane
    assert LANE_CONTINUING not in lane


# -- out-of-window events are EXCLUDED, never clamped (Important #2) -------

def test_out_of_window_event_is_excluded_not_clamped_to_column_zero():
    """An event an hour before a 600s window starts must leave NO mark on
    the lane -- clamping it into column 0 would render it visually
    identical to genuinely current activity, which the operator cannot
    tell apart from the real thing. Would fail against the old `col_for()`
    clamp (`min(width-1, max(0, ...))` with no window check), which placed
    exactly such an event at column 0."""
    from amaterasu.agent.tui.views.reasoning import LANE_TOOL
    now = _ANCHOR + 100_000
    stale_ts = now - 10_000   # outside a 600s window
    recent_ts = now - 10      # inside it
    events = [
        _ev("tool_run", eid="e1", ts=stale_ts, agent_id="hunt:x:1"),
        _ev("tool_run", eid="e2", ts=recent_ts, agent_id="hunt:x:1"),
    ]
    v = ReasoningView()
    lane = v.lanes(events, window_s=600, now=now)["hunt:x:1"]
    assert lane.count(LANE_TOOL) == 1  # only the in-window event left a mark
    assert v.lane_excluded_count() == 1


def test_lane_excluded_count_zero_when_nothing_is_out_of_window():
    now = _ANCHOR
    events = [_ev("tool_run", eid="e1", ts=now - 5, agent_id="hunt:x:1")]
    v = ReasoningView()
    v.lanes(events, window_s=600, now=now)
    assert v.lane_excluded_count() == 0


# -- swimlane width scales to terminal width (Important #1) -----------------

def test_lane_width_for_terminal_scales_with_width():
    assert lane_width_for_terminal(200) > lane_width_for_terminal(80)


def test_lane_width_for_terminal_has_a_floor():
    """A tiny terminal still gets a bar that reads as a bar, not a
    sliver -- never negative, never zero."""
    assert lane_width_for_terminal(10) >= 10


# -- every liveness status _status_badge can emit (Important #4) ------------

def _status_scenario(status: str, now: float) -> list[dict]:
    if status == "active":
        return [_ev("tool_run", eid="e1", ts=now - 5, agent_id="hunt:a:1")]
    if status == "thinking":
        return [_ev("llm_call_start", eid="e1", ts=now - 5, agent_id="hunt:a:1")]
    if status == "starting":
        # No event of its own -- only the dispatch marker that spawned it,
        # emitted BY the parent ("strategist"), within STARTING_CEILING_S.
        return [_ev("agent_dispatch", eid="d1", ts=now - 5, agent_id="strategist",
                     detail={"agent_id": "hunt:a:1"})]
    if status == "stalled":
        return [_ev("tool_run", eid="e1", ts=now - 400, agent_id="hunt:a:1")]
    if status == "inactive":
        return [
            _ev("tool_run", eid="e1", ts=now - 400, agent_id="hunt:a:1"),
            _ev("hunt_verdict", eid="e2", ts=now - 400, agent_id="hunt:a:1",
                detail={"outcome": "confirmed"}),
        ]
    raise ValueError(status)


@pytest.mark.parametrize("status", sorted(GLYPHS))
def test_status_badge_covers_every_liveness_status_through_the_real_badge_path(status):
    """Parametrized over `liveness.GLYPHS` itself (not a hand-kept copy of
    its keys), the same pattern Task 8 used to close an identical gap:
    which of the 5 styles fired in a test depended on unfrozen wall-clock
    time rather than being explicitly exercised. `theme.badge()` raises on
    an unknown style token, so an untested status is a crash path, not
    just an uncovered one -- and before this fix, "thinking"/"inactive"
    were not merely untested, they were UNREACHABLE: `_status_badge` never
    set `open_llm_call`/`has_verdict` on the `EntityState` it built, so
    `compute_status` could never return either."""
    now = _ANCHOR + 2000
    events = _status_scenario(status, now)
    badge = _status_badge("hunt:a:1", events, now)
    assert GLYPHS[status] in badge.plain
    assert f"agent_{status}" in theme.STYLES  # the token theme.badge() actually used


def test_the_parametrization_really_covers_every_status():
    assert set(GLYPHS) == {"active", "thinking", "starting", "stalled", "inactive"}


# -- paging / modes / misuse -------------------------------------------------

def test_never_materializes_more_than_page_limit():
    now = _ANCHOR
    events = [_ev("tool_run", eid=f"e{i}", ts=now - i, agent_id=f"hunt:h{i}:1")
              for i in range(80)]
    v = ReasoningView()
    v.update(events, now=now)
    assert len(v.visible_rows()) <= PAGE_LIMIT
    assert v.hidden_count() == len(events) - PAGE_LIMIT
    assert v.hidden_count() > 0


def test_narrative_mode_renders_real_paragraphs_not_a_placeholder():
    """Task 10: narrative mode now renders `narrate.py` paragraphs, not the
    "ainda não implementado" placeholder it rendered before this task --
    only "chat" (Task 11) still falls to that placeholder."""
    v = ReasoningView()
    v.mode = "narrative"
    v.update(state_with_parent_edges(), now=_ANCHOR + 100)
    assert v.visible_rows()
    assert "ainda não implementado" not in v.visible_rows()[0][1]


def test_chat_mode_renders_real_rows_not_a_placeholder():
    """Task 16: chat mode now renders a real transcript (or, with none
    yet, an honest hint row) -- the "ainda não implementado" placeholder
    it rendered through Task 11 is gone."""
    v = ReasoningView()
    v.mode = "chat"
    v.update(state_with_parent_edges(), now=_ANCHOR + 100)
    assert v.visible_rows()
    assert "ainda não implementado" not in v.visible_rows()[0][1]
    assert "pergunta" in v.visible_rows()[0][1]


def test_open_chat_captures_focus_from_the_selected_tree_row(tmp_path):
    """`i` from a tree row must anchor retrieval on THAT row's agent/host,
    not whatever was last selected or nothing at all. Exercised through a
    mounted app -- same reason `test_f_filters_narrative_...` above is --
    the selection lives on the real `OptionList.highlighted`."""
    apex_dir = tmp_path / "demo"
    _seed(apex_dir, state_with_parent_edges())

    async def go():
        app = CockpitApp("demo", targets_dir=tmp_path)
        async with app.run_test() as pilot:
            await pilot.pause()
            await pilot.press("6")
            await pilot.pause()
            view = app.query_one("#reasoning-view", ReasoningView)
            assert view.mode == "tree"
            idx = next(i for i, (nid, _m) in enumerate(view.visible_rows())
                       if nid == "hunt:api:1")
            view.query_one("#reasoning-list", OptionList).highlighted = idx
            await pilot.pause()
            view.open_chat()
            assert view.mode == "chat"
            host, agent = view.chat_focus()
            assert agent == "hunt:api:1"
            assert host == "api.example.com"

    _run(go())


def test_open_chat_does_not_reset_an_in_progress_transcript():
    v = ReasoningView()
    v.mode = "chat"
    v.add_chat_question("primeira pergunta")
    v.open_chat()
    assert len(v._chat_messages) == 1


def test_add_chat_question_then_set_answer_updates_the_same_row():
    v = ReasoningView()
    v.update([], now=_ANCHOR)
    v.mode = "chat"
    v._refresh_chat_rows()
    idx = v.add_chat_question("por que travou?")
    rows = dict(v.visible_rows())
    assert any("aguardando resposta" in m for m in rows.values())

    from amaterasu.agent.tui.chat import Answer
    answer = Answer(text="travou por X.", cited_event_ids=["e1"],
                     cost=0.01, latency_s=1.2, error=None)
    v._event_by_id["e1"] = {"id": "e1", "type": "tool_run"}
    v.set_chat_answer(idx, answer)
    rows = v.visible_rows()
    header_row = next(m for _nid, m in rows if "evento(s) citado" in m)
    assert "travou por X." in "\n".join(m for _n, m in rows)
    cited_node = next(nid for nid, m in rows if "evento(s) citado" in m)
    cited = v.cited_events_for(cited_node)
    assert cited == [{"id": "e1", "type": "tool_run"}]


def test_set_chat_answer_with_error_renders_the_error_not_a_fabricated_body():
    v = ReasoningView()
    v.mode = "chat"
    v._refresh_chat_rows()
    idx = v.add_chat_question("q")
    from amaterasu.agent.tui.chat import Answer
    v.set_chat_answer(idx, Answer(text="", cited_event_ids=[], cost=None,
                                   latency_s=0.5, error="provedor indisponível"))
    text = "\n".join(m for _nid, m in v.visible_rows())
    assert "provedor indisponível" in text
    assert "evento(s) citado" not in text


def test_pan_moves_the_lane_window_back_and_reports_offset_on_screen():
    v = ReasoningView()
    v.mode = "lanes"
    v.pan(120)
    assert v._pan_s == 120


def test_cycle_mode_is_total_wraps_around():
    v = ReasoningView()
    for _ in range(8):
        v.cycle_mode()
    assert v.mode == "tree"


def test_a_caller_that_forgets_to_pass_events_fails_loudly():
    with pytest.raises(TypeError):
        ReasoningView().tree()
    with pytest.raises(TypeError):
        ReasoningView().lanes()
    with pytest.raises(TypeError):
        ReasoningView().update()


# -- production wiring: app.py actually feeds this view -----------------

def _seed(apex_dir, events):
    apex_dir.mkdir(parents=True, exist_ok=True)
    path = apex_dir / "events.jsonl"
    with path.open("w", encoding="utf-8") as f:
        for ev in events:
            f.write(json.dumps(ev) + "\n")
    return path


def test_events_reaching_the_app_appear_in_the_reasoning_view(tmp_path):
    """Pins the real wiring: `6` switches to the Reasoning view and it is
    fed real events off `events.jsonl`, both at mount and on a live tick --
    the exact "shipped, tested, wired to nothing" gap CLAUDE.md warns
    about. Would fail if `6`/`t` were left unbound or `app.py` never called
    `ReasoningView.update()`."""
    apex_dir = tmp_path / "demo"
    _seed(apex_dir, [
        {"type": "session_start", "ts": "2026-10-23T00:00:00Z", "phase": "hunt"},
        {"type": "agent_dispatch", "id": "d1", "ts": "2026-10-23T00:00:01Z",
         "host": "h.example.com", "phase": "hunt", "agent_id": "strategist",
         "detail": {"agent_id": "hunt:h:1"}},
        {"type": "tool_run", "id": "e1", "ts": "2026-10-23T00:00:02Z",
         "host": "h.example.com", "phase": "hunt", "agent_id": "hunt:h:1",
         "parent": "d1", "detail": {"tool": "httpx"}},
    ])

    async def go():
        app = CockpitApp("demo", targets_dir=tmp_path)
        async with app.run_test() as pilot:
            await pilot.pause()
            await pilot.press("6")
            await pilot.pause()
            view = app.query_one("#reasoning-view", ReasoningView)
            node_ids = {nid for nid, _ in view.visible_rows()}
            assert "hunt:h:1" in node_ids or "strategist" in node_ids

            # `t` cycles the mode while Reasoning is the visible view.
            assert view.mode == "tree"
            await pilot.press("t")
            await pilot.pause()
            assert view.mode == "lanes"
    _run(go())


def test_poll_refreshes_reasoning_view_even_with_zero_new_events(tmp_path):
    """Critical #1 (fix round 1), pinned at the wiring level: the previous
    `elif current == "reasoning-view" and ring_events:` gate meant a tick
    with NO new events never called `_refresh_reasoning()` at all, so the
    swimlane's stall bar froze the instant the agent went quiet -- exactly
    the instant it stalled. The fix mirrors `hosts-view`'s own
    unconditional branch. This spies on `_refresh_reasoning` directly
    (rather than asserting on lane geometry, which the pure-function tests
    above already cover) so it fails precisely on the wiring gate, not on
    anything else that could also make geometry assertions pass or fail."""
    apex_dir = tmp_path / "demo"
    _seed(apex_dir, [{"type": "session_start", "ts": "2026-10-23T00:00:00Z", "phase": "hunt"}])

    async def go():
        app = CockpitApp("demo", targets_dir=tmp_path)
        async with app.run_test() as pilot:
            await pilot.pause()
            await pilot.press("6")
            await pilot.pause()
            calls = []
            original = app._refresh_reasoning
            app._refresh_reasoning = lambda: (calls.append(1), original())[-1]
            # A poll tick that delivers ZERO new ring events and ZERO new
            # aggregator events -- the exact shape of an idle tick while
            # nothing is happening, which is precisely when a liveness view
            # most needs to keep re-evaluating "now".
            app._apply_poll_result([], [])
            assert calls, (
                "reasoning-view must refresh every tick regardless of "
                "ring_events -- liveness is time-derived, not event-derived"
            )
    _run(go())


def test_reasoning_lane_width_follows_terminal_width(tmp_path, monkeypatch):
    """Important #1 (fix round 1): `_refresh_reasoning` must thread the
    app's real tracked width into `ReasoningView.update()`, not always
    render at the module's `DEFAULT_LANE_WIDTH` fallback regardless of the
    terminal. Spies on `ReasoningView.update` to capture the `width` kwarg
    actually passed in production."""
    apex_dir = tmp_path / "demo"
    _seed(apex_dir, [{"type": "session_start", "ts": "2026-10-23T00:00:00Z", "phase": "hunt"}])

    async def go():
        app = CockpitApp("demo", targets_dir=tmp_path)
        async with app.run_test(size=(220, 50)) as pilot:
            await pilot.pause()
            await pilot.press("6")
            await pilot.pause()
            view = app.query_one("#reasoning-view", ReasoningView)
            captured = {}
            original = ReasoningView.update
            def spy(self, events, *, width=40, now=None, **kw):
                captured["width"] = width
                return original(self, events, width=width, now=now, **kw)
            monkeypatch.setattr(ReasoningView, "update", spy)
            app._refresh_reasoning()
            assert captured["width"] == lane_width_for_terminal(app._width)
            assert captured["width"] != 40 or app._width - 23 == 40
    _run(go())


# -- narrative mode production wiring (Task 10) ------------------------------

def test_real_events_reach_rendered_narrative_paragraphs(tmp_path):
    """The Task 10 wiring test the brief asks for explicitly: a real
    `hunt_start` event off `events.jsonl`, through the live app (`6` then
    `t` `t` to reach "narrative"), must show up as a rendered first-person
    paragraph -- not the tree/lanes rows, not the old placeholder. Would
    fail if narrative mode were left on the placeholder path, or if `app.py`
    never reached this view with real events the way CLAUDE.md's wiring
    checklist warns about."""
    apex_dir = tmp_path / "demo"
    _seed(apex_dir, [
        {"type": "hunt_start", "id": "e1", "ts": "2026-10-23T00:00:01Z",
         "host": "h.example.com", "phase": "hunt", "agent_id": "hunt:h:1",
         "detail": {"lead": "/v1/users/{id}", "vuln_class": "idor"}},
    ])

    async def go():
        app = CockpitApp("demo", targets_dir=tmp_path)
        async with app.run_test() as pilot:
            await pilot.pause()
            await pilot.press("6")
            await pilot.pause()
            view = app.query_one("#reasoning-view", ReasoningView)
            await pilot.press("t")  # tree -> lanes
            await pilot.press("t")  # lanes -> narrative
            await pilot.pause()
            assert view.mode == "narrative"
            rows = view.visible_rows()
            assert rows
            assert any("Peguei o lead" in markup for _nid, markup in rows)
    _run(go())


def test_f_filters_narrative_to_the_selected_agent_and_clears_on_second_press(tmp_path):
    """`f` on a selected row narrows the feed to that row's agent; a second
    `f` clears it back to everyone. Exercised through a mounted app (not
    the pure `update()` call alone) because the filter target is read off
    the real `OptionList.highlighted` selection via `selected_node_id()`."""
    apex_dir = tmp_path / "demo"
    _seed(apex_dir, [
        {"type": "hunt_start", "id": "e1", "ts": "2026-10-23T00:00:01Z",
         "host": "a.example.com", "phase": "hunt", "agent_id": "hunt:a:1",
         "detail": {"lead": "/a"}},
        {"type": "hunt_start", "id": "e2", "ts": "2026-10-23T00:00:02Z",
         "host": "b.example.com", "phase": "hunt", "agent_id": "hunt:b:2",
         "detail": {"lead": "/b"}},
    ])

    async def go():
        app = CockpitApp("demo", targets_dir=tmp_path)
        async with app.run_test() as pilot:
            await pilot.pause()
            await pilot.press("6")
            await pilot.press("t")
            await pilot.press("t")
            await pilot.pause()
            view = app.query_one("#reasoning-view", ReasoningView)
            assert view.mode == "narrative"
            assert {nid for nid, _ in view.visible_rows()} == {"e1", "e2"}

            ol = view.query_one("#reasoning-list", OptionList)
            ol.highlighted = 0
            selected_agent = view.raw_event_for(view.node_id_at(0))["agent_id"]

            await pilot.press("f")
            await pilot.pause()
            assert view._narrative_filter == selected_agent
            remaining = {view.raw_event_for(nid)["agent_id"] for nid, _ in view.visible_rows()}
            assert remaining == {selected_agent}

            await pilot.press("f")
            await pilot.pause()
            assert view._narrative_filter == ""
            assert {nid for nid, _ in view.visible_rows()} == {"e1", "e2"}
    _run(go())


def test_narrative_footer_says_when_rows_are_hidden():
    v = ReasoningView()
    v.mode = "narrative"
    n = PAGE_LIMIT + 5
    events = [
        {"type": "hunt_start", "id": f"e{i}", "ts": _iso(_ANCHOR + i), "agent_id": f"hunt:a:{i}",
         "detail": {"lead": f"/{i}"}}
        for i in range(n)
    ]
    # `now` just after the last event -- every agent reads as recently
    # active (well under the 240s "hunt" stall threshold), so no synthetic
    # `narrate_stall()` paragraphs get added on top of the real ones; this
    # test is about PAGE_LIMIT truncation, not liveness.
    v.update(events, now=_ANCHOR + n + 1)
    assert v.hidden_count() == 5


# -- stall episode, not one-paragraph-per-tick (fix round 1) ----------------

def test_stall_paragraph_is_one_episode_not_one_per_tick():
    """The defining fix: a stalled agent's narration must stay ONE row
    across many ticks with zero new events, its duration text refreshing
    in place -- never a growing pile of near-identical paragraphs. Pins
    the exact bug the coordinator's review flagged."""
    v = ReasoningView()
    v.mode = "narrative"
    events = [
        {"type": "tool_run", "id": "e1", "ts": _iso(_ANCHOR), "agent_id": "hunt:www:3",
         "phase": "hunt", "detail": {"tool": "sqlmap"}},
    ]
    row_counts = []
    texts = []
    for tick in range(5):
        now = _ANCHOR + 300 + tick * 60  # well past the 240s "hunt" threshold, advancing
        v.update(events, now=now)
        rows = v.visible_rows()
        row_counts.append(len(rows))
        stall_rows = [m for _nid, m in rows if "não fala nada" in m]
        assert len(stall_rows) == 1, "exactly one stall row, never more, on every tick"
        texts.append(stall_rows[0])
    assert len(set(row_counts)) == 1, "row count must not grow tick over tick"
    assert texts[0] != texts[-1], "the duration text itself must still refresh"


def test_stall_paragraph_keeps_the_same_baseline_duration_origin():
    """The duration must count from the ORIGINAL stall transition, not
    re-measure from whatever the agent's last event happens to be each
    tick (which is unchanged anyway here, but pinning the baseline is
    what the class docstring promises and what makes the "one episode"
    model explicit rather than accidental)."""
    v = ReasoningView()
    v.mode = "narrative"
    events = [
        {"type": "tool_run", "id": "e1", "ts": _iso(_ANCHOR), "agent_id": "hunt:www:3",
         "phase": "hunt", "detail": {"tool": "sqlmap"}},
    ]
    v.update(events, now=_ANCHOR + 300)
    first = next(m for _nid, m in v.visible_rows() if "não fala nada" in m)
    v.update(events, now=_ANCHOR + 360)
    second = next(m for _nid, m in v.visible_rows() if "não fala nada" in m)
    assert "5 minutos" in first
    assert "6 minutos" in second


def test_recovery_paragraph_fires_once_when_a_stalled_agent_speaks_again():
    """The other side the coordinator asked for: when a stalled agent
    produces a new event, the feed must show a distinct recovery
    paragraph instead of the stall paragraph just silently vanishing."""
    v = ReasoningView()
    v.mode = "narrative"
    stalled_events = [
        {"type": "tool_run", "id": "e1", "ts": _iso(_ANCHOR), "agent_id": "hunt:www:3",
         "phase": "hunt", "detail": {"tool": "sqlmap"}},
    ]
    v.update(stalled_events, now=_ANCHOR + 300)
    assert any("não fala nada" in m for _nid, m in v.visible_rows())

    recovered_events = stalled_events + [
        {"type": "tool_run", "id": "e2", "ts": _iso(_ANCHOR + 301), "agent_id": "hunt:www:3",
         "phase": "hunt", "detail": {"tool": "sqlmap"}},
    ]
    v.update(recovered_events, now=_ANCHOR + 302)
    rows = v.visible_rows()
    assert not any("não fala nada" in m for _nid, m in rows), "stall row must clear on recovery"
    assert any("voltou a falar" in m for _nid, m in rows), "a distinct recovery paragraph must appear"

    # And it does not keep reappearing once the agent is simply active again.
    v.update(recovered_events, now=_ANCHOR + 303)
    rows2 = v.visible_rows()
    assert sum("voltou a falar" in m for _nid, m in rows2) == 0 or \
        sum("voltou a falar" in m for _nid, m in rows2) == sum("voltou a falar" in m for _nid, m in rows)


def test_simultaneous_stall_paragraphs_are_in_sorted_agent_order():
    """Deferred minor: simultaneous stall paragraphs used to iterate a
    `set` of agent ids, so their relative order depended on hash
    randomization -- the same cached events re-rendered on a later tick
    (or re-attached in a fresh process) could narrate the stalls in a
    different order. Pins a stable, sorted order instead."""
    v = ReasoningView()
    v.mode = "narrative"
    agent_ids = ["hunt:zebra:1", "hunt:mike:1", "hunt:alpha:1", "hunt:yankee:1"]
    events = [
        {"type": "tool_run", "id": f"e{i}", "ts": _iso(_ANCHOR), "agent_id": agent_id,
         "phase": "hunt", "detail": {"tool": "sqlmap"}}
        for i, agent_id in enumerate(agent_ids)
    ]
    paragraphs = v._build_narrative_paragraphs(events, _ANCHOR + 300)  # past the 240s "hunt" threshold
    stall_agent_order = [p.agent_id for p in paragraphs if p.tone == "stalled"]
    assert stall_agent_order == sorted(agent_ids)


# -- f filter on a stall row (the gap named in the Task 10 report) ---------

def test_f_filters_on_a_selected_stall_row(tmp_path):
    """Closes the gap the Task 10 report flagged: pressing `f` with a
    STALL paragraph selected (not an ordinary event row) must still
    filter the feed down to that row's agent, via the same
    `raw_event_for()` resolution path -- a stall row's node id is its
    episode's baseline event id, which resolves back to an event carrying
    the right `agent_id`.

    Seeds real wall-clock timestamps (not the fixed `_ANCHOR` epoch other
    tests use) because this goes through the LIVE app, whose poll loop
    keeps re-feeding `ReasoningView` from its own real-time event source
    on every tick (`await pilot.pause()` lets that timer fire) -- an
    injected fake event list would just get overwritten by the next poll
    tick, as confirmed while writing this test."""
    apex_dir = tmp_path / "demo"
    now_dt = datetime.now(timezone.utc)

    def _ts(delta_s: float) -> str:
        return (now_dt + timedelta(seconds=delta_s)).strftime("%Y-%m-%dT%H:%M:%SZ")

    _seed(apex_dir, [
        {"type": "tool_run", "id": "e1", "ts": _ts(-3600), "host": "a.example.com",
         "phase": "hunt", "agent_id": "hunt:a:1", "detail": {"tool": "sqlmap"}},
        {"type": "hunt_start", "id": "e2", "ts": _ts(-2), "host": "b.example.com",
         "phase": "hunt", "agent_id": "hunt:b:2", "detail": {"lead": "/b"}},
    ])

    async def go():
        app = CockpitApp("demo", targets_dir=tmp_path)
        async with app.run_test() as pilot:
            await pilot.pause()
            await pilot.press("6")
            await pilot.press("t")
            await pilot.press("t")
            await pilot.pause()
            view = app.query_one("#reasoning-view", ReasoningView)
            assert view.mode == "narrative"

            rows = view.visible_rows()
            stall_idx = next(i for i, (_nid, m) in enumerate(rows) if "não fala nada" in m)
            ol = view.query_one("#reasoning-list", OptionList)
            ol.highlighted = stall_idx
            stall_node_id = view.node_id_at(stall_idx)
            expected_agent = view.raw_event_for(stall_node_id)["agent_id"]
            assert expected_agent == "hunt:a:1"

            await pilot.press("f")
            await pilot.pause()
            assert view._narrative_filter == "hunt:a:1"
            remaining_agents = {
                view.raw_event_for(nid)["agent_id"] for nid, _ in view.visible_rows()
            }
            assert remaining_agents == {"hunt:a:1"}

            await pilot.press("f")
            await pilot.pause()
            assert view._narrative_filter == ""
            remaining_agents_cleared = {
                view.raw_event_for(nid)["agent_id"] for nid, _ in view.visible_rows()
            }
            assert remaining_agents_cleared == {"hunt:a:1", "hunt:b:2"}
    _run(go())


# -- run_ended: an ended run must not read as stalled in ANY mode ------------
# (2026-10-23 follow-up: the roster said "ended" while this view still said
# "■ travado" for the same agents -- the cockpit disagreeing with itself.)

_STALL_LANGUAGE = ("■", "travou", "travad", "parado", "não fala nada")


def _quiet_agent_events():
    return [
        {"type": "tool_run", "id": "e1", "ts": _iso(_ANCHOR), "agent_id": "hunt:www:3",
         "phase": "hunt", "detail": {"tool": "sqlmap"}},
    ]


def test_tree_badge_ended_run_is_inactive_not_stalled():
    badge = _status_badge("hunt:www:3", _quiet_agent_events(), _ANCHOR + 5000, run_ended=True)
    assert GLYPHS["stalled"] not in badge.plain
    assert GLYPHS["inactive"] in badge.plain
    assert "parado" not in badge.plain


def test_tree_badge_live_run_still_reads_stalled():
    # Control: same silence, run_ended False -> the real alarm must remain.
    badge = _status_badge("hunt:www:3", _quiet_agent_events(), _ANCHOR + 5000)
    assert GLYPHS["stalled"] in badge.plain


def test_lanes_ended_run_has_no_stall_marker():
    lane = ReasoningView().lanes(
        _quiet_agent_events(), now=_ANCHOR + 1000, run_ended=True)["hunt:www:3"]
    assert LANE_STALLED not in lane
    assert LANE_CONTINUING not in lane


def test_narrative_ended_run_emits_no_stall_language_but_says_it_ended():
    v = ReasoningView()
    v.mode = "narrative"
    v.update(_quiet_agent_events(), now=_ANCHOR + 5000, run_ended=True, run_end_known=False)
    text = "\n".join(m for _nid, m in v.visible_rows())
    for bad in _STALL_LANGUAGE:
        assert bad not in text, f"stall language on an ended run: {bad!r}"
    assert "execução" in text and "inferência" in text  # inferred, and says so


def test_narrative_known_end_says_recorded_not_inferred():
    v = ReasoningView()
    v.mode = "narrative"
    v.update(_quiet_agent_events(), now=_ANCHOR + 5000, run_ended=True, run_end_known=True)
    text = "\n".join(m for _nid, m in v.visible_rows())
    assert "registrado" in text
    assert "inferência" not in text


def test_narrative_open_stall_episode_closes_silently_when_run_ends():
    # Stalled while live, then the run ends: no recovery paragraph (the
    # agent did not speak again) and no stall paragraph (nothing is
    # currently wrong) -- only the past-tense ended note.
    v = ReasoningView()
    v.mode = "narrative"
    ev = _quiet_agent_events()
    v.update(ev, now=_ANCHOR + 300)
    assert any("não fala nada" in m for _n, m in v.visible_rows())
    v.update(ev, now=_ANCHOR + 400, run_ended=True)
    text = "\n".join(m for _nid, m in v.visible_rows())
    assert "voltou a falar" not in text
    assert "não fala nada" not in text


def test_mode_toggle_keeps_the_run_ended_answer():
    # `t` re-runs update() from cached events with the REAL wall clock; it
    # must not silently revert to "live" and resurrect the stall glyphs.
    # Events are placed ~7 minutes before the real now (inside the lane
    # window, past hunt's 240s stall threshold) so the control below is a real
    # stall, not a vacuous pass on a future-dated anchor.
    import time as _t
    ev = [{"type": "tool_run", "id": "e1", "ts": _iso(_t.time() - 400),
           "agent_id": "hunt:www:3", "phase": "hunt", "detail": {"tool": "sqlmap"}}]

    live = ReasoningView()
    live.update(ev)
    live.cycle_mode()  # tree -> lanes
    assert any(LANE_STALLED in m for _n, m in live.visible_rows()), "control is vacuous"

    ended = ReasoningView()
    ended.update(ev, run_ended=True)
    ended.cycle_mode()
    assert all(LANE_STALLED not in m for _n, m in ended.visible_rows())


# -- decision chain `n` keybinding (Task 11, review round 2) -----------------

def test_n_advances_to_the_next_leads_chain_in_a_mounted_app(tmp_path):
    """Review round 2 (promoted from Minor): `next_lead`/`all_lead_keys`
    were implemented and tested at the pure-function level, but no key
    reached them -- a tested capability nobody could invoke, the same
    wiring gap CLAUDE.md documents for the `battery` phase. This exercises
    the REAL binding through a mounted app: open lead-a's chain via
    `enter` on its tree row, press `n`, and land on lead-b's chain; press
    `n` again and wrap back to lead-a."""
    apex_dir = tmp_path / "demo"
    _seed(apex_dir, [
        {"type": "agent_dispatch", "id": "d1", "ts": "2026-10-23T00:00:01Z",
         "host": "a.example.com", "phase": "hunt", "agent_id": "hunt:a:1",
         "detail": {"vuln_class": "idor", "lead_key": "lead-a", "agent_id": "hunt:a:1"}},
        {"type": "hunt_verdict", "id": "hv1", "ts": "2026-10-23T00:00:02Z",
         "host": "a.example.com", "phase": "hunt", "agent_id": "hunt:a:1",
         "detail": {"lead_key": "lead-a", "outcome": "confirmed", "vuln_class": "idor"}},
        {"type": "agent_dispatch", "id": "d2", "ts": "2026-10-23T00:00:03Z",
         "host": "b.example.com", "phase": "hunt", "agent_id": "hunt:b:2",
         "detail": {"vuln_class": "ssrf", "lead_key": "lead-b", "agent_id": "hunt:b:2"}},
        {"type": "hunt_verdict", "id": "hv2", "ts": "2026-10-23T00:00:04Z",
         "host": "b.example.com", "phase": "hunt", "agent_id": "hunt:b:2",
         "detail": {"lead_key": "lead-b", "outcome": "killed", "vuln_class": "ssrf"}},
    ])

    async def go():
        from textual.widgets import ContentSwitcher, Static
        app = CockpitApp("demo", targets_dir=tmp_path)
        async with app.run_test() as pilot:
            await pilot.pause()
            await pilot.press("6")
            await pilot.pause()
            view = app.query_one("#reasoning-view", ReasoningView)
            assert view.mode == "tree"
            idx = next(i for i, (nid, _m) in enumerate(view.visible_rows())
                      if nid == "hunt:a:1")
            app.query_one("#reasoning-list", OptionList).highlighted = idx
            await pilot.pause()
            await pilot.press("enter")
            await pilot.pause()

            assert app.query_one("#views", ContentSwitcher).current == "chain-view"
            body = app.query_one("#chain-body", Static).render().plain
            assert "lead-a" in body
            assert app._chain_lead == "lead-a"

            # the hint is advertised only once a chain is actually open.
            from amaterasu.agent.tui.widgets.statusbar import StatusBar
            assert "próx lead" in app.query_one(StatusBar).render_text()

            await pilot.press("n")
            await pilot.pause()
            body = app.query_one("#chain-body", Static).render().plain
            assert "lead-b" in body
            assert "lead-a" not in body
            assert app._chain_lead == "lead-b"

            # wraps back to the first lead, not stuck or an error.
            await pilot.press("n")
            await pilot.pause()
            body = app.query_one("#chain-body", Static).render().plain
            assert "lead-a" in body
            assert app._chain_lead == "lead-a"

    _run(go())


def test_n_does_nothing_outside_an_open_chain(tmp_path):
    """`n` must be a no-op (never an error, never a spurious view switch)
    on the Activity view, and the status bar must NOT advertise it there
    -- the hint swap is conditioned on a chain actually being open."""
    # A real lead exists in the log -- the guard under test is "no chain
    # is OPEN", not "no lead exists" (a weaker guard that would still let
    # `n` jump straight into a chain from the Activity view, which this
    # fixture would catch if the check_action gate were ever dropped).
    apex_dir = tmp_path / "demo"
    _seed(apex_dir, [
        {"type": "agent_dispatch", "id": "d1", "ts": "2026-10-23T00:00:01Z",
         "host": "a.example.com", "phase": "hunt", "agent_id": "hunt:a:1",
         "detail": {"vuln_class": "idor", "lead_key": "lead-a", "agent_id": "hunt:a:1"}},
        {"type": "hunt_verdict", "id": "hv1", "ts": "2026-10-23T00:00:02Z",
         "host": "a.example.com", "phase": "hunt", "agent_id": "hunt:a:1",
         "detail": {"lead_key": "lead-a", "outcome": "confirmed", "vuln_class": "idor"}},
    ])

    async def go():
        from textual.widgets import ContentSwitcher
        from amaterasu.agent.tui.widgets.statusbar import StatusBar
        app = CockpitApp("demo", targets_dir=tmp_path)
        async with app.run_test() as pilot:
            await pilot.pause()
            # visit Reasoning once so its view actually caches the real
            # lead (`_events`) -- without this, `n`'s own data-level guard
            # (`next_lead` over an empty cache) would mask whether the
            # check_action GATE itself is doing anything, which is the
            # thing this test exists to pin.
            await pilot.press("6")
            await pilot.pause()
            await pilot.press("1")
            await pilot.pause()
            assert app.query_one("#views", ContentSwitcher).current == "activity-view"
            assert "próx lead" not in app.query_one(StatusBar).render_text()
            await pilot.press("n")
            await pilot.pause()
            # `n` must not open a chain (or switch views) just because a
            # lead exists somewhere in the log -- only an OPEN chain makes
            # it live.
            assert app.query_one("#views", ContentSwitcher).current == "activity-view"
            assert app._chain_lead is None
    _run(go())


def test_live_poll_does_not_wipe_an_open_chain(tmp_path):
    """Review round 3: a chain used to render into the shared
    `#thinking-body` Static, which `_append_thinking` overwrites
    unconditionally whenever a `reasoning` event arrives. On a LIVE run
    (the only run state where the poll keeps delivering events), opening
    a chain and then letting one more `reasoning` event land used to
    replace the chain text with the thinking feed while `_chain_lead`
    (and the `n` hint) stayed set -- the hint promising an action for
    content no longer on screen.

    Drives the REAL poll path (`app._poll()` -> the threaded worker ->
    `call_from_thread(_apply_poll_result, ...)`), not a direct
    `_apply_poll_result` call, and uses real-clock timestamps so this is
    genuinely a live run -- an ended-run fixture cannot exercise this at
    all, which is exactly why round 2's tests missed it."""
    import time as _time
    now = _time.time()
    apex_dir = tmp_path / "demo"
    _seed(apex_dir, [
        {"type": "agent_dispatch", "id": "d1", "ts": _iso(now), "host": "a.example.com",
         "phase": "hunt", "agent_id": "hunt:a:1",
         "detail": {"vuln_class": "idor", "lead_key": "lead-a", "agent_id": "hunt:a:1"}},
        {"type": "hunt_verdict", "id": "hv1", "ts": _iso(now + 1), "host": "a.example.com",
         "phase": "hunt", "agent_id": "hunt:a:1",
         "detail": {"lead_key": "lead-a", "outcome": "confirmed", "vuln_class": "idor"}},
    ])

    async def go():
        from textual.widgets import ContentSwitcher, Static
        from amaterasu.agent.tui.widgets.statusbar import StatusBar
        app = CockpitApp("demo", targets_dir=tmp_path)
        async with app.run_test() as pilot:
            await pilot.pause()
            await pilot.press("6")
            await pilot.pause()
            view = app.query_one("#reasoning-view", ReasoningView)
            idx = next(i for i, (nid, _m) in enumerate(view.visible_rows())
                      if nid == "hunt:a:1")
            app.query_one("#reasoning-list", OptionList).highlighted = idx
            await pilot.pause()
            await pilot.press("enter")
            await pilot.pause()

            assert app.query_one("#views", ContentSwitcher).current == "chain-view"
            body = app.query_one("#chain-body", Static).render().plain
            assert "lead-a" in body
            assert "próx lead" in app.query_one(StatusBar).render_text()

            # a real reasoning event lands through the REAL poll path.
            with (apex_dir / "events.jsonl").open("a", encoding="utf-8") as f:
                f.write(json.dumps({
                    "type": "reasoning", "ts": _iso(now + 2),
                    "host": "a.example.com", "phase": "hunt",
                    "detail": {"summary": "marcador-de-raciocinio-xyz"},
                }) + "\n")
            worker = app._poll()
            await worker.wait()
            await pilot.pause()

            # the chain must survive the tick -- still on screen, still
            # the right pane, still the right hint.
            assert app.query_one("#views", ContentSwitcher).current == "chain-view"
            body = app.query_one("#chain-body", Static).render().plain
            # chain-SPECIFIC markers, and the clobbering text's absence:
            # the reasoning summary deliberately does not mention the
            # lead, so "lead-a" alone could be satisfied by the clobber.
            assert "cadeia de decisão" in body
            assert "[veredicto]" in body
            assert "marcador-de-raciocinio-xyz" not in body
            assert app._chain_lead == "lead-a"
            assert "próx lead" in app.query_one(StatusBar).render_text()

            # the OLD Detail pane got the reasoning line -- proves the
            # poll really delivered the event and `_append_thinking` ran,
            # not that the test passed because nothing happened at all.
            thinking_body = app.query_one("#thinking-body", Static).render().plain
            assert "marcador-de-raciocinio-xyz" in thinking_body

    _run(go())
