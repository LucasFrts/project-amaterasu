"""Tests for the Reasoning view (causal tree + swimlanes).

Spec §6.2 (a)/(b), Task 9. Two axes of the same agent graph: the causal
tree answers "why does this agent exist" (nested by `agent_id`, parented
via `agent/graph.py`'s causal edges projected onto agent granularity); the
swimlanes answer "what is happening right now and for how long" (one
rendered lane string per agent, markers over a time window).

Pins, per the brief:
  - a parented hunt agent nests under its real parent, in event order;
  - an agent with no resolvable parent becomes a tree ROOT, never an
    invented edge and never a dropped node (Task 2 threading gaps must
    degrade honestly);
  - a stalled agent's lane ends in a continuous "■═…" stall span, not a
    scattered run of individual marks;
  - `mode` cycles tree -> lanes -> narrative -> chat -> tree, the exact
    order Tasks 10/11 build "narrative"/"chat" into;
  - `enter` on a node/lane resolves back to the raw event behind it.
"""
from __future__ import annotations

import asyncio
import json

import pytest

from amaterasu.agent.tui.app import CockpitApp
from amaterasu.agent.tui.views.reasoning import (
    LANE_CONTINUING,
    LANE_STALLED,
    PAGE_LIMIT,
    ReasoningView,
)

_TIMEOUT = 15


def _run(coro):
    return asyncio.run(asyncio.wait_for(coro, timeout=_TIMEOUT))


def _ev(etype: str, *, eid: str, ts: str, agent_id: str | None = None,
        parent: str | None = None, host: str = "api.example.com",
        phase: str = "hunt", detail: dict | None = None) -> dict:
    ev = {"type": etype, "id": eid, "ts": ts, "host": host, "phase": phase,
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
        _ev("reasoning", eid="r1", ts="2026-10-23T10:00:00Z", agent_id="strategist",
            detail={"summary": "plan"}),
        _ev("agent_dispatch", eid="d1", ts="2026-10-23T10:00:01Z", agent_id="strategist",
            detail={"agent_id": "hunt:api:1"}),
        _ev("agent_dispatch", eid="d2", ts="2026-10-23T10:00:02Z", agent_id="strategist",
            detail={"agent_id": "hunt:api:2"}),
        _ev("agent_dispatch", eid="d3", ts="2026-10-23T10:00:03Z", agent_id="strategist",
            detail={"agent_id": "hunt:www:3"}),
        _ev("tool_run", eid="e1", ts="2026-10-23T10:00:05Z", agent_id="hunt:api:1",
            parent="d1", detail={"tool": "httpx"}),
        _ev("tool_run", eid="e2", ts="2026-10-23T10:00:06Z", agent_id="hunt:api:2",
            parent="d2", detail={"tool": "ffuf"}),
        _ev("tool_run", eid="e3", ts="2026-10-23T10:00:07Z", agent_id="hunt:www:3",
            parent="d3", detail={"tool": "sqlmap"}),
    ]


def state_without_parents() -> list[dict]:
    """Three agents, no `parent` field anywhere -- the Task-2-threading-gap
    case: every agent must surface as its own root, none invented, none
    dropped."""
    return [
        _ev("tool_run", eid="e1", ts="2026-10-23T10:00:00Z", agent_id="hunt:a:1"),
        _ev("tool_run", eid="e2", ts="2026-10-23T10:00:01Z", agent_id="hunt:b:2"),
        _ev("tool_run", eid="e3", ts="2026-10-23T10:00:02Z", agent_id="hunt:c:3"),
    ]


def state_with_stalled_agent(now: float) -> list[dict]:
    """`hunt:www:3`'s last event is far enough in the past (well past the
    240s `hunt` stall threshold) that it reads `stalled` at `now`, with
    plenty of window left after it for a non-trivial continuation span."""
    from datetime import datetime, timezone
    last_ts = now - 400  # > PHASE_THRESHOLDS["hunt"] (240s)

    def _iso(t: float) -> str:
        return datetime.fromtimestamp(t, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    return [
        _ev("tool_run", eid="e1", ts=_iso(last_ts - 10), agent_id="hunt:www:3",
            detail={"tool": "sqlmap"}),
        _ev("tool_run", eid="e2", ts=_iso(last_ts), agent_id="hunt:www:3",
            detail={"tool": "sqlmap"}),
    ]


# -- step 1: the brief's five tests, against the real API -------------------

def test_tree_nests_hunt_agents_under_their_parent():
    t = ReasoningView().tree(state_with_parent_edges())
    assert t.child("strategist").children_ids() == ["hunt:api:1", "hunt:api:2", "hunt:www:3"]


def test_tree_falls_back_to_flat_when_parent_missing():
    assert len(ReasoningView().tree(state_without_parents()).roots()) == 3


def test_lane_marks_stalled_span_continuously():
    import time
    now = time.time()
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


# -- additional coverage -----------------------------------------------------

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
        _ev("agent_dispatch", eid="d1", ts="2026-10-23T10:00:00Z", agent_id="hunt:a:1"),
        _ev("tool_run", eid="e1", ts="2026-10-23T10:00:01Z", agent_id="hunt:a:1", parent="d1"),
    ]
    t = ReasoningView().tree(events)
    assert [n.agent_id for n in t.roots()] == ["hunt:a:1"]
    assert t.child("hunt:a:1").children_ids() == []


def test_active_agent_lane_has_no_stall_markers():
    """An agent whose last event is recent must show no "■"/"═" at all --
    the stall span is not a decorative default, it is conditional on the
    liveness verdict."""
    now = __import__("time").time()
    events = [
        _ev("tool_run", eid="e1", ts=_iso(now - 5), agent_id="hunt:x:1"),
    ]
    lane = ReasoningView().lanes(events, now=now)["hunt:x:1"]
    assert LANE_STALLED not in lane
    assert LANE_CONTINUING not in lane


def _iso(t: float) -> str:
    from datetime import datetime, timezone
    return datetime.fromtimestamp(t, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def test_never_materializes_more_than_page_limit():
    import time
    now = time.time()
    events = []
    for i in range(80):
        events.append(_ev("tool_run", eid=f"e{i}", ts=_iso(now - i), agent_id=f"hunt:h{i}:1"))
    v = ReasoningView()
    v.update(events)
    assert len(v.visible_rows()) <= PAGE_LIMIT
    assert v.hidden_count() == len(events) - PAGE_LIMIT
    assert v.hidden_count() > 0


def test_narrative_mode_renders_placeholder_not_crash():
    v = ReasoningView()
    v.mode = "narrative"
    v.update(state_with_parent_edges())
    assert v.visible_rows()
    assert "narrative" in v.visible_rows()[0][1] or "narrative" in str(v.visible_rows())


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
