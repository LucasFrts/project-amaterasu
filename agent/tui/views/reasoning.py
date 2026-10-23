"""Reasoning view: causal tree and swimlanes over the agent graph.

Spec §6.2 (a) and (b). Two axes of the same data — a causal tree answering
"why does this agent exist" (orchestrator -> phases -> strategist -> hunt
agents -> their tools/consults) and a time-right swimlane answering "what is
happening right now and for how long". `mode` cycles through all four of the
view's eventual modes (`tree`, `lanes`, `narrative`, `chat`) even though this
task implements only the first two — Tasks 10/11 add `narrative` (this
module's own narrative renderer) and `chat` (the decision-chain zoom) on top
of the same `ReasoningView` class, so the cycle order is pinned by a test
here and must not be renumbered later.

Derivation: `agent/graph.py`'s `build_graph()` already turns an event list
into a node/edge graph with causal edges derived from `ev["parent"]` — that
derivation is REUSED here (`_agent_edges()` calls it directly), not
reimplemented. What `graph.py` does not do is what this view needs: its
nodes are one-per-EVENT (keyed by the event's own `id`), while the causal
tree the operator asked for is one-per-AGENT (so a whole hunt agent's dozens
of tool_run/llm_call events collapse under one `hunt:host:n` node, nested
under whatever dispatched it). `_agent_edges()` is the thin projection layer
that is new here: it takes `graph.py`'s causal event-id edges and maps each
endpoint to its owning `agent_id` (the event's own `agent_id` field — the
entity that emitted it), producing one edge per (child agent, parent agent)
pair instead of one per event. Every other derivation (graph construction,
causal-edge discovery) stays inside `graph.py`; this file never re-parses
`ev["parent"]` itself.

Degradation when `parent` is absent (Task 2 threading gaps, older logs):
`graph.py`'s own edge list simply has no causal edges for those events, so
`_agent_edges()` resolves no parent for the agents involved — they become
tree ROOTS, never a fabricated edge and never a dropped node (every agent_id
seen in the event stream gets a `TreeNode`, root or not). If every agent in
a run has no resolvable parent, the tree is flat — which is itself the
honest signal that the data is flat, not something this view hides.

Color discipline, same as `views/activity.py`: `theme.badge()` is the only
call site that colors anything, badge-only, glyph-paired, backed by
`theme.STYLES`/`liveness.GLYPHS` — never redefined here. Lane markers
(`▶ ▪ ⚠ ◆ ■ ═`) are a distinct, swimlane-specific vocabulary the brief
defines explicitly; they are plain glyphs composed into the lane string,
not routed through `theme.badge()` (a lane is many events over time, not
one badge over one row).
"""
from __future__ import annotations

import time as _time_module
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Literal

from rich.markup import escape as _escape_markup
from rich.text import Text
from textual import on
from textual.app import ComposeResult
from textual.css.query import NoMatches
from textual.widget import Widget
from textual.widgets import OptionList, Static
from textual.widgets.option_list import Option

from amaterasu.agent import graph as agent_graph
from amaterasu.agent.tui import theme
from amaterasu.agent.tui.liveness import GLYPHS, EntityState, compute_status

Mode = Literal["tree", "lanes", "narrative", "chat"]

# Pinned cycle order (test_mode_cycles_through_four_modes) -- Tasks 10/11
# slot "narrative" and "chat" into this same cycle without reordering it.
_MODE_CYCLE: tuple[Mode, ...] = ("tree", "lanes", "narrative", "chat")

# Swimlane marker vocabulary (brief, verbatim) -- distinct from
# `liveness.GLYPHS`, which is about host/agent liveness at a point in time,
# not an event-type-over-time lane.
LANE_ACTIVE = "▶"      # ▶
LANE_TOOL = "▪"        # ▪
LANE_WEAK = "⚠"        # ⚠
LANE_CONSULT = "◆"     # ◆
LANE_STALLED = "■"     # ■
LANE_CONTINUING = "═"  # ═

# Default swimlane width in columns. Real width should scale to the
# terminal (the brief: "time window scales to terminal width"); `update()`
# accepts an explicit `width` for that, this is the fallback for direct/test
# calls that don't have a terminal to measure.
DEFAULT_LANE_WIDTH = 40
DEFAULT_WINDOW_S = 600.0

# `_lane_markup`'s agent_id column width + 1 separating space -- subtracted
# from the real terminal width so the lane bar itself is what actually fits
# on screen, not clipped by Textual at render time with no visible reason.
_LANE_LABEL_WIDTH = 23


def lane_width_for_terminal(total_width: int) -> int:
    """Swimlane column count that fits inside `total_width`, scaling the
    time window to the terminal per the brief ("Time window scales to
    terminal width") instead of always rendering at `DEFAULT_LANE_WIDTH`
    regardless of how wide the real terminal is. Floored so a narrow
    terminal still gets a bar that reads as a bar, not a sliver."""
    return max(10, total_width - _LANE_LABEL_WIDTH)

# Never render more tree nodes / lane rows than this per refresh -- the same
# "say so on screen, never silently truncate" rule `views/activity.py`
# enforces via PAGE_LIMIT/hidden_count().
PAGE_LIMIT = 50

# How many of the most recent raw events `app.py` ever hands this view in
# one `update()` call -- mirrors `views/activity.py`'s own RING_CAPACITY so
# a 19k-event log is never materialized into a tree/lane build in full.
RING_CAPACITY = 500


def _wall_clock() -> float:
    """Real wall-clock "now", isolated to one call site so a test can patch
    just this function instead of the stdlib `time` module globally."""
    return _time_module.time()


def _parse_ts(raw: object) -> float | None:
    """Epoch seconds for an event's `ts`. Never raises."""
    if not isinstance(raw, str) or not raw:
        return None
    try:
        return (
            datetime.strptime(raw, "%Y-%m-%dT%H:%M:%SZ")
            .replace(tzinfo=timezone.utc)
            .timestamp()
        )
    except ValueError:
        return None


# -- tree -------------------------------------------------------------------

@dataclass
class TreeNode:
    agent_id: str
    children: list["TreeNode"] = field(default_factory=list)

    def children_ids(self) -> list[str]:
        return [c.agent_id for c in self.children]


@dataclass
class AgentTree:
    _nodes: dict[str, TreeNode]
    _root_ids: list[str]

    def child(self, agent_id: str) -> TreeNode | None:
        """Look up ANY node in the tree by `agent_id`, not just a direct
        child of the (implicit) root -- the name mirrors the brief's own
        test (`t.child("strategist")`), which reaches a node several hops
        from a true root."""
        return self._nodes.get(agent_id)

    def roots(self) -> list[TreeNode]:
        return [self._nodes[r] for r in self._root_ids]

    def node_ids(self) -> list[str]:
        return list(self._nodes)


def _creates_cycle(parent_of: dict[str, str | None], child: str, candidate_parent: str) -> bool:
    """Would `parent_of[child] = candidate_parent` close a cycle?

    Walks `candidate_parent`'s own (already-committed) ancestor chain; if
    it ever reaches `child`, `child` is already an ancestor of
    `candidate_parent`, so wiring `child`'s parent to `candidate_parent`
    would loop back on itself. `parent` is data off disk (hostile:
    `ev["parent"]` is never validated on write, and this repo has already
    shipped one telemetry-corruption bug) -- a self-loop (`candidate_parent
    == child`) is the 1-hop case of exactly this check, not a separate
    special case."""
    seen = {child}
    cur: str | None = candidate_parent
    while cur is not None:
        if cur in seen:
            return True
        seen.add(cur)
        cur = parent_of.get(cur)
    return False


def _agent_edges(events: list[dict], *, apex: str = "run") -> tuple[dict[str, str | None], list[str]]:
    """Project `graph.py`'s event-id causal edges onto agent_id granularity.

    Returns `(parent_of, order)`: `parent_of[agent_id]` is the first
    resolvable, CYCLE-SAFE parent agent_id (or `None` if the agent has no
    resolvable parent -- it is a root); `order` is every agent_id seen, in
    first-seen order (insertion order downstream, so sibling order matches
    event order, which is what the brief's own test pins).

    A candidate edge that would close a cycle (a 1-node self-loop, a
    mutual 2-node loop, or any longer cycle `parent` chains can form) is
    REJECTED, not applied -- the agent whose edge was rejected stays a
    root, honest and consistent with how an unresolvable parent already
    becomes a root. Rejecting is enough on its own to keep the tree a true
    forest; `_tree_lines`'s `walk()` still carries a visited-set as
    defense in depth in case this invariant is ever broken by a future
    change here."""
    owner_of: dict[str, str] = {}
    order: list[str] = []
    for ev in events:
        if not isinstance(ev, dict):
            continue
        eid, aid = ev.get("id"), ev.get("agent_id")
        if eid and aid and isinstance(eid, str) and isinstance(aid, str):
            owner_of[eid] = aid
        if aid and isinstance(aid, str) and aid not in order:
            order.append(aid)

    parent_of: dict[str, str | None] = {aid: None for aid in order}
    graph = agent_graph.build_graph(events, apex=apex)
    for edge in graph["edges"]:
        if edge.get("kind") != "causal":
            continue
        child_owner = owner_of.get(edge["target"])
        if child_owner is None:
            continue  # the causal child isn't owned by any agent at all
        parent_owner = owner_of.get(edge["source"])
        if parent_owner is None:
            continue  # no resolvable agent-level parent -- stays a root
        if parent_of.get(child_owner) is not None:
            continue  # first resolvable parent already won
        if _creates_cycle(parent_of, child_owner, parent_owner):
            continue  # would loop back on itself -- child stays a root
        parent_of[child_owner] = parent_owner
    return parent_of, order


def _build_tree(events: list[dict], *, apex: str = "run") -> AgentTree:
    parent_of, order = _agent_edges(events, apex=apex)
    nodes = {aid: TreeNode(agent_id=aid) for aid in order}
    roots: list[str] = []
    for aid in order:
        parent_id = parent_of.get(aid)
        if parent_id and parent_id in nodes:
            nodes[parent_id].children.append(nodes[aid])
        else:
            roots.append(aid)
    return AgentTree(_nodes=nodes, _root_ids=roots)


def _status_badge(agent_id: str, events: list[dict], now: float) -> Text:
    """Liveness badge for one agent's tree row -- reuses `liveness.GLYPHS`
    and `compute_status` (never redefined here), routed through
    `theme.badge()` so color stays confined to this one span.

    Builds the same `EntityState` fields `aggregate.py`'s incremental fold
    builds (`has_verdict`, `open_llm_call`, `spawned_ts` off a dispatch
    marker when the agent has no event of its own yet) by scanning this
    agent's events directly -- without these, only 3 of the 5 `Status`
    values (`active`/`stalled`/the zero-signal branch of `stalled`) were
    ever reachable, since `open_llm_call`/`has_verdict` stayed False and
    a childless-but-dispatched agent had no `spawned_ts` at all (caught by
    parametrizing every status through this function in the test file)."""
    last_ts = None
    first_ts = None
    phase = None
    has_verdict = False
    open_llm_call = False
    own_events = False
    for ev in events:
        if ev.get("agent_id") != agent_id:
            continue
        own_events = True
        ts = _parse_ts(ev.get("ts"))
        if ts is not None:
            first_ts = ts if first_ts is None else min(first_ts, ts)
            last_ts = ts if last_ts is None else max(last_ts, ts)
        if ev.get("phase"):
            phase = ev["phase"]
        t = ev.get("type")
        if t == "llm_call_start":
            open_llm_call = True
        elif t in ("llm_call", "llm_call_aborted"):
            open_llm_call = False
        elif t == "hunt_verdict":
            has_verdict = True
    if not own_events:
        # Zero events of its own -- look for the `agent_dispatch` marker
        # that SPAWNED it (mirrors `aggregate.py`'s
        # `_spawn_agent_if_absent`): that marker is emitted BY the parent
        # (its own `agent_id` is the parent's, not this agent's), so the
        # scan above never matches it.
        for ev in events:
            if ev.get("type") != "agent_dispatch":
                continue
            if (ev.get("detail") or {}).get("agent_id") != agent_id:
                continue
            ts = _parse_ts(ev.get("ts"))
            if ts is not None:
                first_ts = ts if first_ts is None else min(first_ts, ts)
            if ev.get("phase"):
                phase = ev["phase"]
    entity = EntityState(
        kind="agent", id=agent_id, phase=phase or "hunt",
        last_event_ts=last_ts, last_event_type=None,
        has_verdict=has_verdict, open_llm_call=open_llm_call,
        spawned_ts=first_ts,
    )
    status, context = compute_status(entity, now)
    glyph = GLYPHS[status]
    style = f"agent_{status}"
    text = agent_id if not context else f"{agent_id} ({context})"
    return theme.badge(style, glyph, text)


def _tree_lines(tree: AgentTree, events: list[dict], now: float) -> list[tuple[str, Text]]:
    """`(agent_id, rendered line)` pairs, depth-first, indented by depth.
    Returns every node -- callers apply PAGE_LIMIT and report what's
    clipped, this function never truncates.

    `visited` is defense in depth, not the primary cycle guard (that is
    `_agent_edges`'s `_creates_cycle` check, which should make a cycle
    impossible to construct in the first place): a legitimate tree never
    revisits a node (each has exactly one parent), so this never fires on
    real data -- but if that invariant is ever broken by a future change
    upstream, recursing on a cyclic structure would blow the stack inside
    a live poll tick instead of just rendering wrong. Skipping an
    already-visited node here is strictly better than that."""
    out: list[tuple[str, Text]] = []
    visited: set[str] = set()

    def walk(node: TreeNode, depth: int) -> None:
        if node.agent_id in visited:
            return
        visited.add(node.agent_id)
        badge = _status_badge(node.agent_id, events, now)
        line = Text("  " * depth)
        line.append_text(badge)
        out.append((node.agent_id, line))
        for child in node.children:
            walk(child, depth + 1)

    for root in tree.roots():
        walk(root, 0)
    return out


# -- lanes --------------------------------------------------------------------

def _glyph_for(ev: dict) -> str | None:
    """Which lane marker (if any) one event contributes. `None` means the
    event leaves no mark on the lane (most event types -- a lane is meant to
    read as geometry, not a second activity feed)."""
    t = ev.get("type")
    if t == "consult":
        return LANE_CONSULT
    if t == "battery_oracle":
        tier = (ev.get("detail") or {}).get("tier")
        if tier == "weak":
            return LANE_WEAK
        if tier == "strong":
            return LANE_ACTIVE
        return None
    if t in ("tool_run", "tool_call"):
        return LANE_TOOL
    if t in (
        "llm_call_start", "llm_call", "reasoning", "agent_dispatch",
        "hunt_verdict", "finding", "session_start",
    ):
        return LANE_ACTIVE
    return None


def _build_lanes(
    events: list[dict], *, window_s: float, width: int, now: float | None = None,
) -> tuple[dict[str, str], int]:
    """Returns `(lanes, excluded_count)`. `excluded_count` is how many
    events with a parseable `ts` fell OUTSIDE `[start_ts, now_ts]` and were
    therefore left off the lane entirely -- never clamped into column 0.
    Clamping would render a stale event (an hour old, outside a 10-minute
    window) visually identical to genuinely current activity: silently
    WRONG, not just silently incomplete, and the operator has no way to
    tell the two apart on screen. `col_for()` is only ever called with a
    timestamp already known to be inside the window."""
    by_agent: dict[str, list[dict]] = {}
    all_ts: list[float] = []
    for ev in events:
        if not isinstance(ev, dict):
            continue
        ts = _parse_ts(ev.get("ts"))
        if ts is not None:
            all_ts.append(ts)
        aid = ev.get("agent_id")
        if aid:
            by_agent.setdefault(aid, []).append(ev)

    now_ts = now if now is not None else (max(all_ts) if all_ts else 0.0)
    start_ts = now_ts - window_s if window_s else now_ts

    def col_for(ts: float) -> int:
        if not window_s:
            return width - 1
        frac = (ts - start_ts) / window_s
        return min(width - 1, max(0, int(frac * width)))

    def in_window(ts: float) -> bool:
        return start_ts <= ts <= now_ts

    excluded = 0
    result: dict[str, str] = {}
    for agent_id, evs in by_agent.items():
        cols = [" "] * width
        first_ts = last_ts = None
        phase = None
        for ev in evs:
            ts = _parse_ts(ev.get("ts"))
            if ts is None:
                continue
            first_ts = ts if first_ts is None else min(first_ts, ts)
            last_ts = ts if last_ts is None else max(last_ts, ts)
            if ev.get("phase"):
                phase = ev["phase"]
            if not in_window(ts):
                excluded += 1
                continue
            glyph = _glyph_for(ev)
            if glyph is not None:
                cols[col_for(ts)] = glyph
        entity = EntityState(
            kind="agent", id=agent_id, phase=phase or "hunt",
            last_event_ts=last_ts, last_event_type=None, spawned_ts=first_ts,
        )
        status, _ = compute_status(entity, now_ts)
        if status == "stalled":
            if last_ts is not None and in_window(last_ts):
                stall_idx = col_for(last_ts)
                cols[stall_idx] = LANE_STALLED
                for i in range(stall_idx + 1, width):
                    cols[i] = LANE_CONTINUING
            else:
                # The transition into "stalled" happened before the
                # visible window even starts (or there is no last event at
                # all) -- the whole window is already-stalled. Fabricating
                # a "■" transition marker inside the window would claim a
                # moment that isn't real; filling the whole lane with the
                # continuing marker says "stalled this entire window" and
                # nothing more than that.
                cols = [LANE_CONTINUING] * width
        result[agent_id] = "".join(cols)
    return result, excluded


# -- the widget ---------------------------------------------------------------

class ReasoningView(Widget):
    """Causal tree (`mode == "tree"`) and swimlanes (`mode == "lanes"`) over
    the same agent graph. `"narrative"`/`"chat"` are reserved slots in the
    mode cycle for Tasks 10/11 -- selecting either here renders an honest
    "not implemented yet" placeholder, never a crash or a blank screen.
    """

    def __init__(
        self,
        *,
        name: str | None = None,
        id: str | None = None,
        classes: str | None = None,
    ) -> None:
        super().__init__(name=name, id=id, classes=classes)
        self.mode: Mode = "tree"
        self._events: list[dict] = []
        self._event_by_id: dict[str, dict] = {}
        self._last_agent_event: dict[str, dict] = {}
        self._rows: list[tuple[str, str]] = []  # (node_id, markup)
        self._shown: list[tuple[str, str]] = []
        self._pan_s: float = 0.0  # swimlane pan offset, seconds back from "now"
        self._hidden: int = 0
        self._lane_excluded: int = 0

    def compose(self) -> ComposeResult:
        yield OptionList(id="reasoning-list")
        yield Static(id="reasoning-footer")

    def on_mount(self) -> None:
        self._refresh_view()

    # -- keyboard surface ----------------------------------------------------

    def focus_list(self) -> None:
        try:
            self.query_one("#reasoning-list", OptionList).focus()
        except NoMatches:
            pass

    def cycle_mode(self) -> Mode:
        idx = _MODE_CYCLE.index(self.mode)
        self.mode = _MODE_CYCLE[(idx + 1) % len(_MODE_CYCLE)]
        self._refresh_view()
        return self.mode

    def pan(self, delta_s: float) -> None:
        """Pan over the swimlane window (bound in `app.py` to `[`/`]`, not
        the brief's own `h`/`l` -- `h` is already the global "Full
        history" binding; see `app.py`'s `BINDINGS` comment for why reusing
        it was rejected). Never negative (can't pan past "now" into the
        future)."""
        self._pan_s = max(0.0, self._pan_s + delta_s)
        self._refresh_view()

    # -- pure data path (the test seam) --------------------------------------

    def tree(self, events: list[dict], *, apex: str = "run") -> AgentTree:
        """The causal tree over `events`. Caches `events` for
        `raw_event_for()`. Pure otherwise -- never mutates `self.mode`."""
        self._cache_events(events)
        return _build_tree(events, apex=apex)

    def lanes(
        self, events: list[dict], window_s: float = DEFAULT_WINDOW_S, *,
        width: int = DEFAULT_LANE_WIDTH, now: float | None = None,
    ) -> dict[str, str]:
        """`{agent_id: lane_string}` over the trailing `window_s` seconds
        ending at `now` (defaults to the latest event timestamp seen).
        Caches `events` for `raw_event_for()`. Also stashes how many
        events fell outside the window as `lane_excluded_count()` -- the
        on-screen "say so" counterpart to `col_for()` never clamping a
        stale event into column 0."""
        self._cache_events(events)
        result, excluded = _build_lanes(events, window_s=window_s, width=width, now=now)
        self._lane_excluded = excluded
        return result

    def lane_excluded_count(self) -> int:
        """How many events the last `lanes()`/`update()` call left out of
        the swimlane because their `ts` fell outside the visible window --
        `0` means nothing was excluded, never a hidden truncation."""
        return self._lane_excluded

    def raw_event_for(self, node_id: str) -> dict | None:
        """The raw event behind one tree node / lane row, for `enter`.
        `node_id` is either a literal event id or an agent_id -- an agent_id
        resolves to that agent's most recent cached event (its emitting
        agent is the natural "what does this node mean" answer; the most
        recent event is usually the verdict/outcome, which is what an
        operator pressing enter wants to see)."""
        ev = self._event_by_id.get(node_id)
        if ev is not None:
            return ev
        return self._last_agent_event.get(node_id)

    def _cache_events(self, events: list[dict]) -> None:
        self._events = list(events)
        self._event_by_id = {}
        self._last_agent_event = {}
        for ev in self._events:
            if not isinstance(ev, dict):
                continue
            eid = ev.get("id")
            if eid:
                self._event_by_id[eid] = ev
            aid = ev.get("agent_id")
            if aid:
                self._last_agent_event[aid] = ev  # last write wins -> most recent

    # -- production entry point ----------------------------------------------

    def update(
        self, events: list[dict], *, width: int = DEFAULT_LANE_WIDTH,
        now: float | None = None,
    ) -> None:
        """Rebuild the view from `events` (required -- see module docstring
        on `views/activity.py`'s rejected defensive-`getattr` design, the
        same rule applies here).

        `now` defaults to the real wall clock (production: liveness is
        time-derived, not event-derived -- see `app.py`'s unconditional
        per-tick refresh of this view) but is an explicit override so a
        test can simulate two ticks seconds apart in real wall-clock time
        without actually sleeping."""
        self._lane_width = width
        now = now if now is not None else _wall_clock()
        if self.mode == "tree":
            t = self.tree(events)
            lines = _tree_lines(t, events, now)
            self._rows = [(aid, _text_markup(line)) for aid, line in lines]
            self._hidden = max(0, len(self._rows) - PAGE_LIMIT)
        elif self.mode == "lanes":
            lane_map = self.lanes(events, width=width, now=now - self._pan_s)
            self._rows = [(aid, _lane_markup(aid, lane)) for aid, lane in sorted(lane_map.items())]
            self._hidden = max(0, len(self._rows) - PAGE_LIMIT)
        else:
            self._cache_events(events)
            self._rows = [("_placeholder", _escape_markup(
                f"modo '{self.mode}' ainda não implementado — pressione 't' para ciclar"))]
            self._hidden = 0
        self._refresh_view()

    # -- rendering -------------------------------------------------------------

    def visible_rows(self) -> list[tuple[str, str]]:
        return self._rows[-PAGE_LIMIT:]

    def hidden_count(self) -> int:
        return getattr(self, "_hidden", 0)

    def _refresh_view(self) -> None:
        target = self.visible_rows()
        try:
            ol = self.query_one("#reasoning-list", OptionList)
            footer = self.query_one("#reasoning-footer", Static)
        except NoMatches:
            self._shown = list(target)
            return
        if target != self._shown:
            ol.clear_options()
            if target:
                ol.add_options([Option(markup) for _, markup in target])
            self._shown = list(target)
        label = f"modo: {self.mode}"
        if self.mode == "lanes":
            if self._pan_s:
                label += f"  (deslocado -{int(self._pan_s)}s)"
            if self._lane_excluded:
                label += f"  {self._lane_excluded} evento(s) fora da janela"
        hidden = self.hidden_count()
        if hidden:
            label += f"  … +{hidden} nó(s)"
        if not self._rows:
            label += "  (sem dados)"
        footer.update(_escape_markup(label) if hidden or not self._rows else label)

    def node_id_at(self, index: int | None) -> str | None:
        """The node/agent id backing the mounted row at `index` (as handed
        by an `OptionList.OptionSelected.option_index`). Mirrors
        `ActivityView.row_at()` -- the public seam a caller uses instead of
        reaching into `self._shown` directly."""
        if index is None or not 0 <= index < len(self._shown):
            return None
        return self._shown[index][0]

    def selected_node_id(self) -> str | None:
        try:
            idx = self.query_one("#reasoning-list", OptionList).highlighted
        except NoMatches:
            return None
        if idx is None or not 0 <= idx < len(self._shown):
            return None
        return self._shown[idx][0]


def _text_markup(line: Text) -> str:
    """Textual markup string for a `rich.Text` built via `theme.badge()` --
    same constraint `views/activity.py._markup_for` documents: a raw
    `rich.Text` with a `"$token"` style crashes Rich's own `Style.parse()`,
    only Textual's markup-string parser resolves `$token`. Rebuilds the
    line from its spans the same way."""
    plain = line.plain
    spans = [(s.start, s.end, s.style) for s in line.spans if s.style]
    if not spans:
        return _escape_markup(plain)
    points = sorted({0, len(plain)} | {p for s, e, _ in spans for p in (s, e)})
    parts: list[str] = []
    for a, b in zip(points, points[1:]):
        if a >= b:
            continue
        styles = [st for s, e, st in spans if s <= a < e]
        seg = _escape_markup(plain[a:b])
        parts.append(f"[{' '.join(styles)}]{seg}[/]" if styles else seg)
    return "".join(parts)


def _lane_markup(agent_id: str, lane: str) -> str:
    return f"{_escape_markup(agent_id):<22} {_escape_markup(lane)}"
