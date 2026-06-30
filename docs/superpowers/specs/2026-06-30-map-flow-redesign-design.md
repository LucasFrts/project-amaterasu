# Dashboard event visualization redesign — Flow / Map / Logs

Date: 2026-06-30
Status: approved design → implementation plan next

## Problem

The dashboard's **Map** renders one ReactFlow card per event. With a real run
(airbnb.com, 554 events) that means:

- `tool_call` (304) + `heartbeat` (180) = ~88% of events → card spam.
- `parent` is **0** across the whole log (only `finding`/`decision` ever set it,
  and none fired), so the graph has **no causal edges** — it is just
  `target → host → loose event`. Nothing reads as a connected flow.
- Global-phase events (`recon`/`fingerprint`/`rank`/`report`, `host=None`) hang
  orphaned at the top.
- Cards are titled by raw type (`tool_run`, `tool_call`), not semantically.
- The host-active "pulse" added earlier is not legible among the noise.

Goal: see and understand amaterasu's processes as a **connected, sequential
flow** across phases, per host, without the noise.

## Decisions (locked with user)

1. **New `Flow` tab** — dense swimlane timeline (the primary "what happened, in
   order, per host" view).
2. **`Timeline` tab → `Logs`** — keep the raw chronological text list, just
   relabel.
3. **`Map` improved** — keep the ReactFlow graph but make it a real flow:
   sequential chain per host, semantic card titles, expandable detail, noise
   hidden by default.
4. Flow X-axis = **compressed time** (clamp idle gaps). Render = **plain SVG**
   with a hand-rolled linear scale (no `d3-scale` dependency — it's 1-D linear).
5. Multi-host handling = **lanes per host** (+ one `GLOBAL` lane for host-less
   phases).

Event taxonomy:
- **Infra (never a card; drive status/pulse):** `session_start`, `session_end`,
  `phase_change`, `heartbeat`.
- **Work (rendered):** `tool_run`, `tool_call`, `llm_call`, `reasoning`,
  `consult`, `decision`, `finding`, `loop_detected`, `directive_consumed`,
  `limit_hit`.

## Component A — Flow tab

### `flow/model.js` (pure, deterministic, unit-tested)

`buildFlowModel(events, { gapClampSec = 5, pxPerSec = 8 } = {})` → `{ lanes, phases, width, activeHost }`

- Sort events ascending by `ts`.
- **Compressed time scale (hand-rolled):** `x[0] = 0`;
  `x[i] = x[i-1] + min(Δt_seconds, gapClampSec) · pxPerSec`. Idle gaps collapse
  to a fixed width; bursts keep a minimum separation. `width` = last x + margin.
  All events (incl. heartbeat) participate in the time scale; heartbeat is just
  not emitted as a point.
- **Lanes:** `GLOBAL` (events with `host == null`) first, then one lane per host
  in order of first appearance. Each lane: `{ key, label, points, active }`.
- **Points:** every work event → `{ id, type, x, laneKey, host, phase, ts,
  detail, label }`. `heartbeat` and infra types are excluded from points.
- **Phase bands:** from global `phase_change` events → `[{ phase, x0, x1 }]`
  spanning to the next phase_change (last → `width`).
- **activeHost:** host of the last `heartbeat` (fallback: last work event's host).

### `components/FlowView.jsx` (SVG)

- Phase bands as background `<rect>`s with a top label.
- Each lane = a horizontal baseline; points drawn at `(x, laneY)`.
- Glyph per type:

  | type | glyph | color |
  |---|---|---|
  | `tool_run` | ● r4 | sky |
  | `tool_call` | · r1.5 | sky-dim |
  | `llm_call` | ◦ r3 | violet |
  | `reasoning` | ◦ r3 | violet |
  | `decision` | ◆ r4 | cyan |
  | `consult` | ▲ r4 | amber |
  | `finding` | ✓/✗ | emerald / red (by `confirmed`) |
  | `loop_detected`/`limit_hit`/`error` | ⚠ | red |

- The `activeHost` lane label + baseline **pulse** (`animate-pulse`).
- **hover** point → tooltip (semantic label + ts + host).
- **click** point with a host → `DetailPanel` (shared, see Component C).
- Empty state: if no work events yet, show "waiting for activity…".

## Component B — Logs tab

Rename only. `Tabs` shows `Logs`; it renders the existing `Timeline.jsx`
unchanged (raw chronological list). No behavior change.

## Component C — Map improvements

Keep ReactFlow but turn the loose star into a flow:

1. **`ts` on graph nodes.** `agent/graph.py::build_graph` adds `"ts":
   ev.get("ts")` (and keeps existing fields). The only backend change; purely
   additive, safe for all consumers.
2. **Sequential edges (frontend-derived).** A pure helper
   `sequenceEdges(nodes)` orders each host's (and GLOBAL's) work nodes by `ts`
   and links consecutive ones `e_n → e_{n+1}` (kind `sequence`, animated). The
   first node of a host still gets its `containment` edge from the host node;
   subsequent nodes chain instead of fanning out. `patch.js::eventToNode`
   carries `ts` so streamed nodes chain too.
3. **Semantic card titles.** `NodeCard` shows a semantic label as the title
   (`nuclei → exit 0`, `decision: <summary>`, `consult: <reason>`,
   `llm_call: <model/phase>`), with the raw type as a small caption. Reuse/extend
   the existing `body()` logic; promote it to the title line.
4. **Expandable organized detail.** Extract the `<aside>` currently inline in
   `MapView` into `components/DetailPanel.jsx`; render known fields as labeled
   rows (tool, args, exit, stdout snippet / reason, choice / vuln_class,
   confirmed) instead of raw `JSON.stringify`. Falls back to JSON for unknown
   shapes. Reused by both Map and Flow.
5. **Hide noise by default.** Add `llm_call` and `tool_call` to `NODE_STYLE`
   (so they get a toggle chip) and seed `hidden` with both. `tool_call` orphans
   (host=null) stop cluttering the top; user can toggle them on.

## Data flow

`TargetDetail` already loads `events` (initial `fetchEvents` + WS prepend) and
passes `target`. Wire:
- `Flow` tab → `<FlowView events={events} apex={apex} />`.
- `Logs` tab → `<Timeline events={events} />` (existing).
- `Map` unchanged wiring; reads `/graph` + WS as today.

Events arrive newest-first in `TargetDetail`; `buildFlowModel` sorts ascending,
so order of arrival doesn't matter.

## Testing

- `flow/model.test.js`: gap clamping; GLOBAL + per-host lanes; phase bands;
  heartbeat/infra excluded from points; `activeHost` from last heartbeat;
  empty-events → empty model.
- `components/FlowView.test.jsx` (RTL): renders lanes + points; active lane has
  `animate-pulse`; clicking a point opens the detail panel.
- `graph/patch.test.js`: `eventToNode` carries `ts`; `sequenceEdges` chains
  consecutive same-host nodes by ts and does not cross hosts.
- `components/nodes/NodeCard.test.jsx`: semantic title for `tool_run`/`decision`.
- `components/MapView` (or patch): `hidden` seeds `llm_call` + `tool_call`.
- `agent/tests/test_graph` (py): node includes `ts`.

## Files

New:
- `dashboard/frontend/src/flow/model.js` (+ `model.test.js`)
- `dashboard/frontend/src/components/FlowView.jsx` (+ `FlowView.test.jsx`)
- `dashboard/frontend/src/components/DetailPanel.jsx`

Changed:
- `dashboard/frontend/src/components/Tabs` usage in `screens/TargetDetail.jsx`
  (tabs list + Flow/Logs wiring).
- `dashboard/frontend/src/graph/patch.js` (`eventToNode` ts; `sequenceEdges`).
- `dashboard/frontend/src/graph/layout.js` (render `sequence` edges).
- `dashboard/frontend/src/components/nodes/NodeCard.jsx` (semantic title).
- `dashboard/frontend/src/components/MapView.jsx` (hidden seed; use DetailPanel +
  sequenceEdges).
- `agent/graph.py` (add `ts` to nodes).

## Out of scope (YAGNI)

- Enriching `heartbeat` to carry the running tool (pulse stays host-level).
- Real causal `parent` wiring in the orchestrator (separate effort).
- Canvas rendering / virtualization (SVG is fine at hundreds of points; revisit
  only if a run produces thousands of *work* events — tool_call already the
  worst at 304).
- Aggregating `tool_call` into counts (kept as tiny points per user's "dense
  trail" choice).
