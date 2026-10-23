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
from textual.widgets import Input, OptionList, Static
from textual.widgets.option_list import Option

from amaterasu.agent import graph as agent_graph
from amaterasu.agent.tui import theme
from amaterasu.agent.tui.liveness import GLYPHS, EntityState, compute_status
from amaterasu.agent.tui.narrate import (
    NarrationContext,
    Paragraph,
    narrate,
    narrate_all,
    narrate_ended,
    narrate_recovery,
    narrate_stall,
)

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


def _agent_entity_state(agent_id: str, events: list[dict]) -> EntityState:
    """Full `EntityState` for one agent, scanning its whole event history --
    not just its last event. Shared by `_status_badge` (tree rows) and
    `_narrative_paragraphs` (the stall-augmentation in narrative mode):
    without scanning the full history, `has_verdict`/`open_llm_call` stay
    False and a childless-but-dispatched agent has no `spawned_ts` at all,
    which silently collapses 3 of the 5 `Status` values onto "stalled" --
    exactly the gap `test_status_badge_covers_every_liveness_status...`
    caught for `_status_badge` in Task 9's review; `_narrative_paragraphs`
    would have reintroduced the identical bug (an `inactive`/`thinking`
    agent wrongly narrated as `stalled`) if it built its own
    last-event-only `EntityState` instead of sharing this one."""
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
    return EntityState(
        kind="agent", id=agent_id, phase=phase or "hunt",
        last_event_ts=last_ts, last_event_type=None,
        has_verdict=has_verdict, open_llm_call=open_llm_call,
        spawned_ts=first_ts,
    )


def _status_badge(
    agent_id: str, events: list[dict], now: float, *, run_ended: bool = False,
) -> Text:
    """Liveness badge for one agent's tree row -- reuses `liveness.GLYPHS`
    and `compute_status` (never redefined here), routed through
    `theme.badge()` so color stays confined to this one span."""
    entity = _agent_entity_state(agent_id, events)
    status, context = compute_status(entity, now, run_ended=run_ended)
    glyph = GLYPHS[status]
    style = f"agent_{status}"
    text = agent_id if not context else f"{agent_id} ({context})"
    return theme.badge(style, glyph, text)


def _tree_lines(
    tree: AgentTree, events: list[dict], now: float, *, run_ended: bool = False,
) -> list[tuple[str, Text]]:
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
        badge = _status_badge(node.agent_id, events, now, run_ended=run_ended)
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
    run_ended: bool = False,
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
        status, _ = compute_status(entity, now_ts, run_ended=run_ended)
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


# -- decision chain (zoom) ---------------------------------------------------
#
# Spec §6.2 (c), Task 11. `chain_for()` answers "why did THIS lead live or
# die", not "what is the swarm doing" (tree/lanes/narrative). Six ordered
# stages: sinal -> teoria -> aposta -> acao -> evidencia -> veredicto.
#
# Correlation key: a lead has no single canonical identifier across every
# event type that touches it -- `hunt_verdict.detail.lead_key` is the most
# reliable one (emitted at `orchestrator.py` for every closed lead), so an
# "anchor" scan collects every event carrying that exact `lead_key` first,
# and reads `host`/`agent_id`/`vuln_class` off whichever anchor has them.
# From there, `agent_id` is the correlator for the per-agent stages
# (payload_forge/impact_check/consult carry `agent_id`, not `lead_key`), and
# `(host, vuln_class)` is the correlator for the host-wide strategist calls
# (director/reflection reason per HOST, not per lead) and the pre-hunt
# battery (battery_oracle runs before any agent is dispatched, so it has
# neither `agent_id` nor `lead_key` -- only `host` + the probed `vuln_class`).
#
# Verified against the real emit sites (not the design doc's shorthand list)
# before writing this:
#   - `agent/orchestrator.py` emits NO "fingerprint" or "authz_leads" event
#     type at all -- `agent/fingerprint.py` has no `elog` import, and the
#     authz candidates `battery/authz_leads.py` detects are routed straight
#     into `impact_validation.impact_check()` without their own telemetry.
#     So the brief's literal "sinal <- fingerprint + authz_leads" has NO
#     backing event in a real `events.jsonl` to source from, full stop.
#     `sinal` is therefore left with NO event source below -- it reads
#     MISSING for every lead today, which is the true state of the
#     telemetry, not a gap in this view. A first instinct (REJECTED on
#     review) was to proxy it off a WEAK-tier `battery_oracle` for this
#     (host, vuln_class): that is wrong on two counts, not one -- it
#     double-counts (the same event already backs `evidencia` below, so
#     one event would read as two independent stages corroborating each
#     other when there is only one), and it is the identical bug class
#     this branch has spent its whole length fighting (four optimistic
#     liveness states, a pessimistic mirror, a cross-view contradiction, a
#     blank screen 2709 tests called healthy): the display asserting
#     something the system did not actually record. A stage honestly
#     marked missing is information; a stage filled with the nearest
#     available event is misinformation that looks like information.
#     KNOWN FOLLOW-UP (not done here -- a pipeline change, not a cockpit
#     one, and this branch is near the end of its plan): the real fix is
#     an actual `fingerprint`/`authz_leads` emit, attributable per
#     (host, vuln_class) or `lead_key`. Candidate call sites, one grep
#     away: `agent/fingerprint.py` has no `elog` param anywhere in its
#     public functions -- it would need one threaded in from
#     `orchestrator.py`'s fingerprint-phase caller, emitting per detected
#     tech/vuln-class signal; `agent/battery/authz_leads.py:detect()`
#     returns candidate dicts with no telemetry call at all -- an
#     `elog.emit("authz_leads", host=..., detail={"vuln_class": "idor",
#     "url": ..., "param": ...})` could be added right where
#     `orchestrator.py` calls `_authz_detect(...)` (~line 1351, inside
#     `_run_battery`) for each candidate it returns.
#   - `evidencia` additionally draws on the per-lead `evidence` event (the
#     7-Q gate's own verdict on a candidate) -- it is not in the brief's
#     list, but it is the ONE evidence-shaped event that carries `lead_key`
#     directly (`orchestrator.py` emits it with `detail={"lead_key": lk, ...}`
#     at every gate call), so leaving it out would throw away the most
#     reliable evidence signal available for exactly the reason this view
#     exists.
#   - `teoria`/`aposta` both read off `reflection` (`detail.focus`,
#     `detail.impact_bet`) -- the SAME event answers both questions ("what
#     do I now believe" vs "what am I betting on"), read through two
#     different fields, not two different events.

STAGE_ORDER: tuple[str, ...] = (
    "sinal", "teoria", "aposta", "acao", "evidencia", "veredicto",
)

# Per-stage PT-BR label for the rendered chain (`acao`/`evidencia` carry no
# diacritics in the Python identifier -- ASCII stage names are the public
# API per the brief -- but the operator-facing word does).
STAGE_LABELS: dict[str, str] = {
    "sinal": "sinal", "teoria": "teoria", "aposta": "aposta",
    "acao": "ação", "evidencia": "evidência", "veredicto": "veredicto",
}

# Never render more than this many matched events per stage -- say so on
# screen (`ChainStage.hidden`) rather than an unbounded dump of every
# battery_oracle probe this host ever ran for this class.
STAGE_LINE_LIMIT = 4

# Stage-specific missing-stage text, where the generic "no event yet"
# phrasing would be less actionable than naming WHAT is actually missing.
# `sinal` is the standing case: it is not that the agent skipped a step,
# it is that nothing in the pipeline emits this signal today (see the
# module note above) -- the operator needs to read that as a telemetry
# gap, not as "the hunter never looked for a signal here".
_MISSING_STAGE_TEXT: dict[str, str] = {
    "sinal": (
        "o run não registrou sinal para esse lead — hoje nem o "
        "fingerprint nem a detecção de leads de authz emitem esse "
        "evento (lacuna de telemetria conhecida, não um agente que "
        "pulou a etapa)."
    ),
}
# Tense-neutral on purpose: a stage that was never recorded reads the same
# on a live run and a finished one, and "ainda" (yet) is a claim about the
# future -- on an ended run it would say the stage might still arrive.
_DEFAULT_MISSING_STAGE_TEXT = (
    "nenhum evento registrado sustenta este estágio; nada foi inventado aqui."
)


@dataclass
class ChainStage:
    name: str
    present: bool
    lines: list[str] = field(default_factory=list)
    source_event_ids: list[str] = field(default_factory=list)
    hidden: int = 0


@dataclass
class Chain:
    lead_key: str
    host: str | None
    vuln_class: str | None
    stages: list[ChainStage]
    run_ended: bool = False

    def stage(self, name: str) -> ChainStage | None:
        return next((s for s in self.stages if s.name == name), None)

    def missing_stages(self) -> list[str]:
        """Stage names with NO real event behind them -- never a stage this
        module invented text for. The brief's binding rule: an incomplete
        chain must say so, not pretend."""
        return [s.name for s in self.stages if not s.present]


def _dedup_events(evs: list[dict]) -> list[dict]:
    seen: set[object] = set()
    out: list[dict] = []
    for ev in evs:
        key = ev.get("id") or id(ev)
        if key in seen:
            continue
        seen.add(key)
        out.append(ev)
    return out


def _render_stage(name: str, evs: list[dict], ctx: NarrationContext) -> ChainStage:
    """Renders matched events through `narrate.py`'s own registry -- the
    chain speaks in the SAME first-person voice as narrative mode, never a
    second, parallel prose layer (the brief: "reuse rather than writing a
    parallel prose layer"). Capped at `STAGE_LINE_LIMIT`, the overflow
    always stated via `ChainStage.hidden`, never silently dropped."""
    ordered = sorted(_dedup_events(evs), key=lambda e: _parse_ts(e.get("ts")) or 0.0)
    lines: list[str] = []
    ids: list[str] = []
    for ev in ordered[:STAGE_LINE_LIMIT]:
        p = narrate(ev, ctx)
        if p is not None:
            lines.append(p.text)
        eid = ev.get("id")
        if eid:
            ids.append(eid)
    hidden = max(0, len(ordered) - STAGE_LINE_LIMIT)
    return ChainStage(name=name, present=bool(lines), lines=lines,
                      source_event_ids=ids, hidden=hidden)


def chain_for(events: list[dict], lead_key: str, *, run_ended: bool = False) -> Chain:
    """The decision chain for one lead: `sinal -> teoria -> aposta -> acao ->
    evidencia -> veredicto`, each stage sourced from real events only (see
    the module-level note above for exactly which event types, verified
    against the emit sites). An unresolvable `lead_key` (never seen in
    `events`) degrades to a chain with every stage missing -- never a
    crash, never a fabricated stage."""
    real = [ev for ev in events if isinstance(ev, dict)]

    def _ts(ev: dict) -> float:
        return _parse_ts(ev.get("ts")) or 0.0

    anchors = sorted(
        (ev for ev in real if (ev.get("detail") or {}).get("lead_key") == lead_key),
        key=_ts,
    )
    host = next((ev.get("host") for ev in anchors if ev.get("host")), None)
    agent_id = next((ev.get("agent_id") for ev in anchors if ev.get("agent_id")), None)
    vuln_class = next(
        ((ev.get("detail") or {}).get("vuln_class") for ev in anchors
         if (ev.get("detail") or {}).get("vuln_class")),
        None,
    )

    dispatch_ev = None
    if agent_id:
        dispatch_ev = next(
            (ev for ev in real if ev.get("type") == "agent_dispatch"
             and (ev.get("detail") or {}).get("agent_id") == agent_id),
            None,
        )
        if dispatch_ev is not None and host is None:
            host = dispatch_ev.get("host")

    ctx = NarrationContext()

    # sinal -- see module note: fingerprint/authz_leads emit no event of
    # their own, and battery_oracle is DELIBERATELY not reused here (it
    # already backs evidencia -- reusing it would double-count one event
    # as two independent stages). No real source exists today, so this
    # stage is unconditionally empty -- it reads MISSING, honestly,
    # rather than being filled with the nearest available event.
    sinal_evs: list[dict] = []

    # teoria / aposta -- the strategist reasons per HOST, not per lead_key;
    # `director`'s reprioritize/drop and `reflection`'s focus both name a
    # vuln_class, the finest grain available to match this lead against.
    teoria_evs: list[dict] = []
    reflection_matches: list[dict] = []
    if host and vuln_class:
        for ev in real:
            if ev.get("host") != host:
                continue
            d = ev.get("detail") or {}
            if ev.get("type") == "director":
                named = set(d.get("reprioritize") or []) | set(d.get("drop") or [])
                if vuln_class in named:
                    teoria_evs.append(ev)
            elif ev.get("type") == "reflection":
                if vuln_class in str(d.get("focus") or ""):
                    teoria_evs.append(ev)
                    reflection_matches.append(ev)
    aposta_evs = [ev for ev in reflection_matches if (ev.get("detail") or {}).get("impact_bet")]

    # acao -- the dispatch that spawned this lead's hunt agent, plus any
    # payload_forge that same agent ran (payload_forge carries agent_id,
    # never lead_key).
    acao_evs = [ev for ev in anchors if ev.get("type") == "agent_dispatch"]
    if dispatch_ev is not None:
        acao_evs.append(dispatch_ev)
    if agent_id:
        acao_evs += [
            ev for ev in real if ev.get("type") == "payload_forge"
            and ev.get("agent_id") == agent_id
        ]

    # evidencia -- battery's STRONG-tier proof, impact_validation's authz
    # replay (`impact_check`, agent-scoped), and the 7-Q gate's own
    # per-lead `evidence` verdict (the one of the three that actually
    # carries `lead_key`).
    evidencia_evs: list[dict] = []
    if host and vuln_class:
        evidencia_evs += [
            ev for ev in real if ev.get("type") == "battery_oracle"
            and ev.get("host") == host
            and (ev.get("detail") or {}).get("vuln_class") == vuln_class
            and (ev.get("detail") or {}).get("tier") == "strong"
        ]
    if agent_id:
        evidencia_evs += [
            ev for ev in real if ev.get("type") == "impact_check"
            and ev.get("agent_id") == agent_id
        ]
    evidencia_evs += [
        ev for ev in anchors if ev.get("type") == "evidence"
    ]

    # veredicto -- the lead's own hunt_verdict, plus any senior consult the
    # same hunt agent made on the way there.
    veredicto_evs = [ev for ev in anchors if ev.get("type") == "hunt_verdict"]
    if agent_id:
        veredicto_evs += [
            ev for ev in real if ev.get("type") == "consult"
            and ev.get("agent_id") == agent_id
        ]

    stages = [
        _render_stage("sinal", sinal_evs, ctx),
        _render_stage("teoria", teoria_evs, ctx),
        _render_stage("aposta", aposta_evs, ctx),
        _render_stage("acao", acao_evs, ctx),
        _render_stage("evidencia", evidencia_evs, ctx),
        _render_stage("veredicto", veredicto_evs, ctx),
    ]
    return Chain(lead_key=lead_key, host=host, vuln_class=vuln_class,
                stages=stages, run_ended=run_ended)


def all_lead_keys(events: list[dict]) -> list[str]:
    """Every `lead_key` seen in `events`, first-seen order, deduped --
    the universe `next_lead`/a future `prev_lead` cycle over."""
    order: list[str] = []
    seen: set[str] = set()
    for ev in events:
        if not isinstance(ev, dict):
            continue
        lk = (ev.get("detail") or {}).get("lead_key")
        if lk and lk not in seen:
            seen.add(lk)
            order.append(lk)
    return order


def next_lead(events: list[dict], current: str) -> str | None:
    """The lead after `current` in `all_lead_keys()` order, wrapping back to
    the first lead after the last -- `None` only when there are no leads at
    all in `events`. `current` not found (e.g. stale selection) lands on the
    first lead rather than raising, the same "degrade honestly, never
    crash" rule the rest of this module follows."""
    keys = all_lead_keys(events)
    if not keys:
        return None
    if current not in keys:
        return keys[0]
    idx = keys.index(current)
    return keys[(idx + 1) % len(keys)]


def render_chain_text(chain: Chain) -> str:
    """Operator-facing PT-BR text for one `Chain` -- every stage, in order,
    EVERY missing one named as missing rather than skipped (so the absence
    reads as a stated fact, not a rendering gap), and a trailing summary
    line when any are missing. `chain.run_ended` steers only the one
    phrasing that could otherwise misread as a live claim: an ended run's
    missing veredicto is history ("terminou sem veredicto"), never "ainda"
    (still/yet), which would claim the lead is still open."""
    head = f"cadeia de decisão — lead {chain.lead_key}"
    if chain.vuln_class:
        head += f" ({chain.vuln_class})"
    out = [head, ""]
    for stg in chain.stages:
        label = STAGE_LABELS[stg.name]
        if not stg.present:
            if stg.name == "veredicto" and chain.run_ended:
                out.append(
                    f"[{label}] — a execução terminou sem um veredicto "
                    "registrado para este lead.")
            else:
                out.append(
                    f"[{label}] — "
                    f"{_MISSING_STAGE_TEXT.get(stg.name, _DEFAULT_MISSING_STAGE_TEXT)}")
            out.append("")
            continue
        out.append(f"[{label}]")
        for text in stg.lines:
            out.append(f"  • {text}")
        if stg.hidden:
            out.append(f"  … +{stg.hidden} evento(s) a mais neste estágio")
        out.append("")
    missing = chain.missing_stages()
    if missing:
        pt = ", ".join(STAGE_LABELS[m] for m in missing)
        out.append(
            f"Estágios ausentes: {pt} — a cadeia está incompleta, isso é "
            "dito, não escondido.")
    return "\n".join(out).rstrip() + "\n"


# -- the widget ---------------------------------------------------------------

class ReasoningView(Widget):
    """Causal tree (`mode == "tree"`), swimlanes (`mode == "lanes"`),
    first-person Portuguese narration (`mode == "narrative"`, Task 10) and
    read-only Q&A (`mode == "chat"`, Task 16, spec §8/§14 decision 10) over
    the same agent graph.

    Chat mode (Task 16): the ACTUAL asking (building a `chat.ChatSession`,
    calling its provider, writing to `cockpit.jsonl`) lives in `app.py`,
    which owns the provider and the apex directory -- this view only owns
    the transcript (`_chat_messages`) and its rendering. `open_chat()`
    captures the operator's current focus (the selected row's agent/host,
    from whatever mode was active a moment before) so `app.py`'s retrieval
    anchors on that, never the whole cached event list; `add_chat_question`/
    `set_chat_answer` let `app.py` show the question immediately (the
    provider call runs off the UI thread) and then fill in the answer once
    it resolves. `cited_events_for()` is the `↵` seam: opening an answer
    row resolves to the real events it cited, by id, against this view's
    own `_event_by_id` cache -- never a fabricated list.

    Narrative mode (`narrate.py`, zero LLM calls): every cached event
    becomes one `Paragraph` via `narrate_all()`. On top of that, ONE
    synthetic stall paragraph per STALL EPISODE (not one per tick) --
    `_build_narrative_paragraphs` tracks, per agent, whether it was
    already stalled on the previous call; the first tick of a new episode
    calls `narrate_stall()` and pins a baseline (`_agent_stall_tracking`),
    every later tick while still stalled reuses that same baseline so the
    row's "há N minutos" keeps counting up in place instead of the feed
    accumulating one near-identical paragraph per tick (fix round 1: the
    first version of this view did exactly that, which buried the signal
    in its own restatement). The other side is told too: the tick an agent
    stops reading `stalled` after an episode, `narrate_recovery()` adds a
    distinct "voltou a falar" paragraph rather than letting the stall
    paragraph merely stop appearing, which the operator would otherwise
    have to notice by absence.

    `f` filters the feed down to one agent (the one behind the selected
    row), toggled off by pressing it again. The feed auto-follows the tail
    (`▾ ao vivo`, shown in the footer) and pauses the instant the operator
    scrolls away from the bottom -- it only resumes once they scroll back
    down themselves, never forced from code while they are deliberately
    looking at something older.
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
        self._lane_width: int = DEFAULT_LANE_WIDTH
        # Narrative mode (Task 10): `_narrative_filter` is an agent_id (or
        # "" for no filter); `_narrative_follow` is whether the feed is
        # currently auto-scrolling to the tail (see `_refresh_narrative_view`).
        self._narrative_filter: str = ""
        self._narrative_follow: bool = True
        # Per-agent stall episode tracking (Task 10, fix round 1): one
        # stall paragraph per EPISODE, not one per tick -- `baseline_ts`
        # pins the episode's start so "há N minutos" keeps counting from
        # the same origin while the row's text refreshes in place, and a
        # `False`/absent entry lets a transition back out of "stalled" be
        # told as a distinct recovery paragraph. See `_build_narrative_paragraphs`.
        self._agent_stall_tracking: dict[str, dict] = {}
        self._last_run_ended = False
        self._last_run_end_known = False
        # Chat mode (Task 16): the transcript this view owns. Each entry is
        # `{"question": str, "answer": Answer | None}` -- `None` means the
        # question was submitted but the provider hasn't answered yet
        # (`app.py`'s call runs off the UI thread). `_chat_citations` maps a
        # rendered row's node_id to the real event ids an answer cited, for
        # `cited_events_for()`.
        self._chat_messages: list[dict] = []
        self._chat_citations: dict[str, list[str]] = {}
        self._chat_focus_host: str | None = None
        self._chat_focus_agent: str | None = None

    def compose(self) -> ComposeResult:
        yield OptionList(id="reasoning-list")
        yield Input(placeholder="pergunte sobre este run…", id="reasoning-chat-input")
        yield Static(id="reasoning-footer")

    def on_mount(self) -> None:
        self.query_one("#reasoning-chat-input", Input).display = False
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
        if self._events:
            # Rebuild `_rows` for the NEW mode from the already-cached
            # events right away, rather than leaving the previous mode's
            # rows mounted until the next external `update()` tick -- on a
            # live run that tick is only ~300ms away, but pressing `t` and
            # seeing the wrong mode's rows for even one render is exactly
            # the kind of "looks wired but isn't" gap this cockpit exists
            # to avoid.
            self.update(
                self._events, width=self._lane_width,
                run_ended=self._last_run_ended,
                run_end_known=self._last_run_end_known)
        else:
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

    def toggle_narrative_agent_filter(self) -> None:
        """`f`: narrow the narrative feed down to one agent -- the agent
        behind the currently selected row -- or clear the filter if one is
        already applied. Re-derives `_rows` from the already-cached events
        immediately (no need to wait for the next `update()` tick), using
        the same `width`/`now` the last `update()` call used."""
        if self._narrative_filter:
            self._narrative_filter = ""
        else:
            node_id = self.selected_node_id()
            ev = self.raw_event_for(node_id) if node_id else None
            agent = (ev or {}).get("agent_id") if ev else None
            self._narrative_filter = agent or node_id or ""
        self.update(
            self._events, width=self._lane_width, run_ended=self._last_run_ended,
            run_end_known=self._last_run_end_known)

    # -- chat (Task 16) --------------------------------------------------------

    def cached_events(self) -> list[dict]:
        """The bounded recent-events window the last `tree()`/`lanes()`/
        `update()` call cached -- this is the universe `app.py` retrieves
        chat context over (never the whole on-disk log; see
        `chat.build_context`'s own module docstring for why)."""
        return list(self._events)

    def open_chat(self) -> None:
        """`i`: jump straight into chat mode (unlike `t`, which cycles
        through all four). Captures the operator's focus from WHATEVER
        mode was active a moment ago -- a tree/lane row's node_id IS an
        agent_id, so that's the focused agent directly; its most recent
        cached event (if any) supplies the focused host. Switching modes
        more than once (`i` pressed again while already in chat) leaves
        the focus and transcript untouched -- it must not reset a
        conversation the operator is mid-way through."""
        if self.mode != "chat":
            agent_id = None
            if self.mode in ("tree", "lanes"):
                agent_id = self.selected_node_id()
            self._chat_focus_agent = agent_id
            ev = self._last_agent_event.get(agent_id) if agent_id else None
            self._chat_focus_host = (ev or {}).get("host") if ev else None
            self.mode = "chat"
        self._refresh_chat_rows()
        self.focus_chat_input()

    def focus_chat_input(self) -> None:
        try:
            self.query_one("#reasoning-chat-input", Input).focus()
        except NoMatches:
            pass

    def chat_focus(self) -> tuple[str | None, str | None]:
        """`(focus_host, focus_agent)` captured by the last `open_chat()`
        call -- what `app.py` anchors retrieval on."""
        return self._chat_focus_host, self._chat_focus_agent

    def add_chat_question(self, question: str) -> int:
        """Appends a pending question (answer `None`) and returns its
        index -- `app.py` holds onto that index and passes it back to
        `set_chat_answer()` once the provider resolves, so two questions
        in flight at once can never cross-write each other's answer."""
        idx = len(self._chat_messages)
        self._chat_messages.append({"question": question, "answer": None})
        self._refresh_chat_rows()
        return idx

    def set_chat_answer(self, idx: int, answer) -> None:
        if 0 <= idx < len(self._chat_messages):
            self._chat_messages[idx]["answer"] = answer
        self._refresh_chat_rows()

    def cited_events_for(self, node_id: str) -> list[dict] | None:
        """The real events behind an answer row's citations, or `None` if
        `node_id` isn't an answer row at all (the caller falls back to
        whatever else `enter` means elsewhere). Never fabricates a
        placeholder for a cited id this view has no cached event for --
        that id is just left out, same "degrade honestly" rule as every
        other lookup in this module."""
        ids = self._chat_citations.get(node_id)
        if ids is None:
            return None
        return [self._event_by_id[i] for i in ids if i in self._event_by_id]

    def _chat_rows(self) -> list[tuple[str, str]]:
        """Pure render of `_chat_messages` into `(node_id, markup)` rows --
        the input box is a separate mounted widget, not a row, so this
        never needs to special-case "no messages yet" beyond a single
        hint row."""
        self._chat_citations = {}
        if not self._chat_messages:
            return [("_chat_hint", _escape_markup(
                "faça uma pergunta sobre este run e pressione enter — "
                "toda resposta cita os eventos em que se baseou"))]
        rows: list[tuple[str, str]] = []
        for idx, msg in enumerate(self._chat_messages):
            q_id = f"chat:{idx}:q"
            rows.append((q_id, _escape_markup(f"> {msg['question']}")))
            a_id = f"chat:{idx}:a"
            answer = msg["answer"]
            if answer is None:
                badge = theme.badge("input_empty", "…", "aguardando resposta")
                rows.append((a_id, _text_markup(badge)))
                continue
            if answer.error:
                badge = theme.badge("phase_blocked", "✗", answer.error)
                rows.append((a_id, _text_markup(badge)))
                continue
            cost = "não medido" if answer.cost is None else f"${answer.cost:.4f}"
            n = len(answer.cited_event_ids)
            header = (f"modelo: {answer.model} · custo: {cost} · "
                      f"latência: {answer.latency_s:.1f}s · "
                      f"{n} evento(s) citado(s) de {answer.context_event_count}")
            badge = theme.badge("evidence_strong", "✓", header)
            rows.append((a_id, _text_markup(badge)))
            self._chat_citations[a_id] = list(answer.cited_event_ids)
            body_id = f"chat:{idx}:a_body"
            rows.append((body_id, _escape_markup(answer.text.replace("\n", "  "))))
            self._chat_citations[body_id] = list(answer.cited_event_ids)
        return rows

    def _refresh_chat_rows(self) -> None:
        self._rows = self._chat_rows()
        self._hidden = 0
        self._refresh_view()

    def _build_narrative_paragraphs(
        self, events: list[dict], now: float, *, run_ended: bool = False,
        run_end_known: bool = False,
    ) -> list[Paragraph]:
        """Every cached event narrated, in order, PLUS the stall-episode
        logic documented on the class docstring: one `narrate_stall()`
        paragraph per agent currently stalled, reusing the SAME episode
        baseline on every tick the episode continues (so the row's
        duration refreshes in place instead of the feed gaining a new,
        near-identical paragraph every tick), and one `narrate_recovery()`
        paragraph the tick an episode ends.

        Liveness is computed via `_agent_entity_state` (an agent's FULL
        event history, not just its last event) -- using only the last
        event would silently mislabel an `inactive`/`thinking` agent as
        `stalled`, the same bug class `_status_badge` was fixed for."""
        ctx = NarrationContext()
        real = [ev for ev in events if isinstance(ev, dict)]
        paragraphs = narrate_all(real, ctx)
        # sorted(): simultaneous stall/recovery/ended paragraphs must come
        # out in the same order on every call -- iterating a set here
        # means that order depends on hash randomization (PYTHONHASHSEED),
        # so the same run attached twice could narrate its stalls in a
        # different order each time. Nondeterminism in the one view meant
        # to be trusted on re-read costs more than this fix.
        agent_ids = sorted({ev["agent_id"] for ev in real if ev.get("agent_id")})
        for agent_id in agent_ids:
            entity = _agent_entity_state(agent_id, real)
            if entity.last_event_ts is None:
                continue  # no own event yet -- _status_badge's "starting" path, not narrated here
            status, _context = compute_status(entity, now, run_ended=run_ended)
            state = self._agent_stall_tracking.get(agent_id)
            if run_ended and status == "inactive" and not entity.has_verdict:
                # The run is over: this agent is silent because there is
                # nothing left to run, not because it is stuck. A stall
                # paragraph would claim a present-tense problem that does
                # not exist, and a recovery paragraph would claim it
                # spoke again, which it did not -- so neither is emitted;
                # the only honest thing to say is a past-tense "ended"
                # note. Any open episode is closed silently (no recovery).
                last_ev = _last_event_for_agent(real, agent_id)
                paragraphs.append(narrate_ended(
                    agent_id=agent_id, silent_for=now - entity.last_event_ts,
                    last_type=(last_ev.get("type") if last_ev else None) or "?",
                    known=run_end_known,
                    source_event_id=last_ev.get("id") if last_ev else None,
                    ts=last_ev.get("ts") if last_ev else None,
                ))
                self._agent_stall_tracking[agent_id] = {"stalled": False}
                continue
            if status == "stalled":
                if state is None or not state.get("stalled"):
                    # First tick of a NEW episode -- pin the baseline so
                    # later ticks keep counting from the same origin
                    # instead of each tick re-measuring from its own,
                    # ever-later "last own event" (which is unchanged
                    # anyway while silent, but pinning makes the intent
                    # explicit and survives a future refactor).
                    last_ev = _last_event_for_agent(real, agent_id)
                    state = {
                        "stalled": True,
                        "baseline_ts": entity.last_event_ts,
                        "last_type": (last_ev.get("type") if last_ev else None) or "?",
                        "source_event_id": last_ev.get("id") if last_ev else None,
                        "ts": last_ev.get("ts") if last_ev else None,
                    }
                    self._agent_stall_tracking[agent_id] = state
                paragraphs.append(narrate_stall(
                    agent_id=agent_id, silent_for=now - state["baseline_ts"],
                    last_type=state["last_type"],
                    source_event_id=state["source_event_id"], ts=state["ts"],
                ))
            else:
                if state is not None and state.get("stalled"):
                    last_ev = _last_event_for_agent(real, agent_id)
                    paragraphs.append(narrate_recovery(
                        agent_id=agent_id, silent_for=now - state["baseline_ts"],
                        source_event_id=last_ev.get("id") if last_ev else None,
                        ts=last_ev.get("ts") if last_ev else None,
                    ))
                self._agent_stall_tracking[agent_id] = {"stalled": False}
        return paragraphs

    # -- pure data path (the test seam) --------------------------------------

    def tree(self, events: list[dict], *, apex: str = "run") -> AgentTree:
        """The causal tree over `events`. Caches `events` for
        `raw_event_for()`. Pure otherwise -- never mutates `self.mode`."""
        self._cache_events(events)
        return _build_tree(events, apex=apex)

    def lanes(
        self, events: list[dict], window_s: float = DEFAULT_WINDOW_S, *,
        width: int = DEFAULT_LANE_WIDTH, now: float | None = None,
        run_ended: bool = False,
    ) -> dict[str, str]:
        """`{agent_id: lane_string}` over the trailing `window_s` seconds
        ending at `now` (defaults to the latest event timestamp seen).
        Caches `events` for `raw_event_for()`. Also stashes how many
        events fell outside the window as `lane_excluded_count()` -- the
        on-screen "say so" counterpart to `col_for()` never clamping a
        stale event into column 0."""
        self._cache_events(events)
        result, excluded = _build_lanes(
            events, window_s=window_s, width=width, now=now, run_ended=run_ended)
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

    def lead_key_for_node(self, node_id: str) -> str | None:
        """The `lead_key` behind a tree/lane row (`node_id` is an agent_id
        there) -- the first `detail.lead_key` found among that agent's own
        cached events. `None` when nothing ties this node to a lead (a
        narrative row's id is an event id, not an agent id, and some
        agents never get far enough to own a `lead_key`-bearing event)."""
        for ev in self._events:
            if not isinstance(ev, dict):
                continue
            if ev.get("agent_id") == node_id:
                lk = (ev.get("detail") or {}).get("lead_key")
                if lk:
                    return lk
        return None

    def chain_for_lead(self, lead_key: str) -> Chain:
        """The chain for an explicit `lead_key` over the cached events,
        with the same `run_ended` the last `update()` used."""
        return chain_for(self._events, lead_key, run_ended=self._last_run_ended)

    def next_lead_key(self, current: str | None) -> str | None:
        """The lead after `current` (wrapping) among the cached events'
        leads; `None` when there are no leads at all."""
        return next_lead(self._events, current or "")

    def chain_for_node(self, node_id: str) -> Chain | None:
        """The decision chain for the lead behind `node_id`, or `None` if
        this node isn't tied to any lead -- the caller (`app.py`) falls
        back to the raw-event view in that case, never a blank/crashed
        chain screen."""
        lk = self.lead_key_for_node(node_id)
        if lk is None:
            return None
        return chain_for(self._events, lk, run_ended=self._last_run_ended)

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
        now: float | None = None, run_ended: bool = False,
        run_end_known: bool = False,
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
        # Remembered so a mode/filter toggle that re-runs `update()` from
        # the cached events keeps the same "has the run ended" answer the
        # last tick used, instead of silently reverting to "live".
        self._last_run_ended = run_ended
        self._last_run_end_known = run_end_known
        now = now if now is not None else _wall_clock()
        if self.mode == "tree":
            t = self.tree(events)
            lines = _tree_lines(t, events, now, run_ended=run_ended)
            self._rows = [(aid, _text_markup(line)) for aid, line in lines]
            self._hidden = max(0, len(self._rows) - PAGE_LIMIT)
        elif self.mode == "lanes":
            lane_map = self.lanes(
                events, width=width, now=now - self._pan_s, run_ended=run_ended)
            self._rows = [(aid, _lane_markup(aid, lane)) for aid, lane in sorted(lane_map.items())]
            self._hidden = max(0, len(self._rows) - PAGE_LIMIT)
        elif self.mode == "narrative":
            self._cache_events(events)
            recent = events[-RING_CAPACITY:]
            paragraphs = self._build_narrative_paragraphs(
                recent, now, run_ended=run_ended, run_end_known=run_end_known)
            if self._narrative_filter:
                paragraphs = [p for p in paragraphs if p.agent_id == self._narrative_filter]
            self._rows = [
                (p.source_event_id or p.agent_id or "_stall", _narrative_markup(p))
                for p in paragraphs
            ]
            self._hidden = max(0, len(self._rows) - PAGE_LIMIT)
        else:  # chat (Task 16)
            self._cache_events(events)
            self._rows = self._chat_rows()
            self._hidden = 0
        self._refresh_view()

    # -- rendering -------------------------------------------------------------

    def visible_rows(self) -> list[tuple[str, str]]:
        return self._rows[-PAGE_LIMIT:]

    def hidden_count(self) -> int:
        return getattr(self, "_hidden", 0)

    def _sync_chat_input_visibility(self) -> None:
        """The chat input box is only meaningful (and only ever focusable)
        in `mode == "chat"` -- every other mode hides it, same as the
        direct-form/roster-overlay "only one transient layer at a time"
        rule `app.py` enforces at its own level."""
        try:
            self.query_one("#reasoning-chat-input", Input).display = (
                self.mode == "chat")
        except NoMatches:
            pass

    def _refresh_view(self) -> None:
        self._sync_chat_input_visibility()
        if self.mode == "narrative":
            self._refresh_narrative_view()
            return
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

    def _refresh_narrative_view(self) -> None:
        """Narrative mode's own refresh path -- the "never `clear()` +
        rebuild, scroll/selection survive refreshes" rule, but with an
        auto-follow twist the tree/lanes modes don't need: scroll to the
        tail on every new paragraph UNLESS the operator has scrolled away
        from the bottom on purpose, in which case following pauses until
        they scroll back down themselves (never forced back from code --
        that would fight a deliberate scroll-up to read something older).
        Hidden/filtered/paused state is always said on screen, never silent
        (the brief's "if anything is hidden, say so" rule)."""
        target = self.visible_rows()
        try:
            ol = self.query_one("#reasoning-list", OptionList)
            footer = self.query_one("#reasoning-footer", Static)
        except NoMatches:
            self._shown = list(target)
            return
        at_bottom = ol.scroll_y >= ol.max_scroll_y
        if self._shown and not at_bottom:
            self._narrative_follow = False
        elif at_bottom:
            self._narrative_follow = True
        if target != self._shown:
            ol.clear_options()
            if target:
                ol.add_options([Option(markup) for _, markup in target])
            self._shown = list(target)
            if self._narrative_follow:
                self.call_after_refresh(lambda: ol.scroll_end(animate=False))
        label = "modo: narrative"
        if self._narrative_filter:
            label += f"  filtro: {self._narrative_filter}"
        label += "  ▾ ao vivo" if self._narrative_follow else "  ⏸ pausado (role até o fim pra retomar)"
        hidden = self.hidden_count()
        if hidden:
            label += f"  … +{hidden} parágrafo(s)"
        if not self._rows:
            label += "  (sem eventos)"
        footer.update(_escape_markup(label))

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


# -- narrative --------------------------------------------------------------

# tone -> (theme.STYLES token, glyph, short PT-BR label). Every tone
# `narrate.py` can produce maps to a real token here -- a tone that drifted
# out of sync would raise inside `theme.badge()`, never render unstyled.
_TONE_BADGE: dict[str, tuple[str, str, str]] = {
    "neutral": ("phase_done", "•", "neutral"),
    "weak": ("evidence_weak", "⚠", "fraco"),
    "stalled": ("agent_stalled", "■", "travado"),
    "finding": ("finding_confirmed", "✓", "achado"),
}


def _fmt_narrative_ts(raw: object) -> str:
    """`"HH:MM:SS"` out of an ISO-ish `ts`, or a dash for a synthetic
    paragraph with no backing timestamp (`narrate_stall`'s `ts=None`) --
    mirrors `views/activity.py`'s own `_fmt_time`, kept local here rather
    than imported so this module has no dependency on that one's private
    helpers."""
    if not isinstance(raw, str) or len(raw) < 19:
        return "--:--:--"
    return raw[11:19]


def _last_event_for_agent(events: list[dict], agent_id: str) -> dict | None:
    """The most recent (by `ts`) event owned by `agent_id`, or `None` if it
    has none in `events`. Shared by `ReasoningView._build_narrative_paragraphs`
    for both the stall-episode baseline and the recovery paragraph."""
    own = [ev for ev in events if ev.get("agent_id") == agent_id]
    if not own:
        return None
    return max(own, key=lambda ev: _parse_ts(ev.get("ts")) or float("-inf"))


def _narrative_markup(p: "Paragraph") -> str:
    """Textual markup for one narration paragraph: time · agent · tone
    badge (color confined to the badge, always glyph + text, per
    `theme.py`'s hard rule) · the plain prose, uncolored."""
    style, glyph, label = _TONE_BADGE.get(p.tone, _TONE_BADGE["neutral"])
    badge = theme.badge(style, glyph, label)
    prefix = f"{_fmt_narrative_ts(p.ts)} {(p.agent_id or '-'):<22} "
    plain = f"{prefix}{badge.plain}  {p.text}"
    if not badge.style:
        return _escape_markup(plain)
    start, end = len(prefix), len(prefix) + len(badge.plain)
    return (
        _escape_markup(plain[:start])
        + f"[{badge.style}]{_escape_markup(plain[start:end])}[/]"
        + _escape_markup(plain[end:])
    )
