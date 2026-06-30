# Dashboard Flow / Map redesign — horizontal card storyline + explanatory click

Date: 2026-06-30
Status: approved design → implementation plan next
Supersedes the Flow portion of `2026-06-30-map-flow-redesign-design.md` (the
dots-swimlane). That spec's Logs rename and Map taxonomy stand; this one
replaces the Flow rendering and rewrites the detail panel.

## Problem

Three concrete defects in the live dashboard (`dashboard/frontend`):

1. **Map orphan cards.** A streamed hosted event (e.g. `tool_run` on a host not
   yet in the graph) renders with **no domain parent**, floating loose. It only
   corrects on a full screen reload. Root cause: the live SSE reducer
   `graph/patch.js::applyEvent` adds the event node and a `host:<h> → <id>`
   containment edge but **never creates the `host:` node**. The view then drops
   the dangling edge (`MapView.jsx`: `edges.filter(e => ids.has(e.source) &&
   ids.has(e.target))`), so the card has no parent. The full `/graph` fetch is
   fine because backend `agent/graph.py::build_graph` synthesizes host nodes via
   `ensure_host`; host nodes are **derived, never emitted as events**, and the
   live path forgot to derive them.

2. **Edges carry no meaning.** The dashed sky links between e.g. `httpx-fp →
   nuclei` are `sequence` edges (`patch.js::sequenceEdges`) meaning only "ran
   next on this host." They look like an interaction but have no label and no
   explanation, so two unrelated `tool_run`s read as if they are talking to each
   other.

3. **Flow is unreadable + click is useless.** Flow is a compressed-time swimlane
   of tiny circle-glyphs (`flow/model.js` + `FlowView.jsx`). Hard to read; the
   domain is an external axis label, not a thing you can act on. Clicking any
   node opens a `DetailPanel` that dumps fields / raw JSON — it never explains
   *what is happening* or the *relation* between connected nodes.

Goal: Flow becomes a readable, horizontal, card-based **storyline** that starts
at `[Recon iniciado]`, lists the domains, then forks into one **raia (lane) per
domain** flowing left→right through its phases — reusing the **same cards as
Map**. Clicking any card on **either** page explains, in plain language, what
happened there and how it relates to its neighbors.

## Decisions (locked with user)

1. **Flow shape = milestone storyline**, not one-card-per-event. A hunt emits
   hundreds of events; only milestones become cards. Tool/LLM/reasoning noise is
   **collapsed into the enclosing phase card** as a count + surfaced on click.
2. **Flow orientation = horizontal.** `[Recon iniciado] → [N domínios listados]`
   shared spine, then branches into horizontal lanes; each lane **starts with a
   domain card** (no external lane-label line, no dots) and flows right through
   its phase/stage cards.
3. **Reuse Map primitives.** Flow renders with ReactFlow + the existing
   `NodeCard` + the shared `DetailPanel`, just with a deterministic swimlane
   layout instead of dagre. Pan/zoom/minimap come free.
4. **Click explanation synthesized on the frontend** (deterministic JS) from
   data already in `events` — no orchestrator changes, no new LLM cost. Matches
   the repo's "deterministic code wherever possible" philosophy.
5. **Map is not restructured** — only the orphan fix, legible edge semantics,
   and the shared explanatory `DetailPanel`. The storyline rewrite is Flow-only.

Event taxonomy (unchanged from prior spec):
- **Infra (never a card; drive status/pulse):** `session_start`, `session_end`,
  `phase_change`, `heartbeat`.
- **Work:** `tool_run`, `tool_call`, `llm_call`, `reasoning`, `consult`,
  `decision`, `finding`, `loop_detected`, `directive_consumed`, `limit_hit`.

## Work item 1 — Map orphan fix (`graph/patch.js`)

`applyEvent(graph, ev)` must ensure structural ancestry exists before adding a
hosted event, mirroring backend `ensure_host`:

- If `ev.host` is set and no `host:<ev.host>` node exists in `graph.nodes`,
  append a `host` node `{ id:'host:<h>', type:'host', host:h, label:h, data:{} }`
  and a `target:<apex> → host:<h>` containment edge. (The `target` node already
  exists from the initial `/graph` fetch; if absent, also synthesize it from
  `apex`.)
- Then proceed as today (append event node + its containment/causal edges).
- Idempotent: re-streaming the same event still no-ops; host node created once.

`applyEvent` currently has no `apex` in scope. Thread `apex` through from
`MapView` (`applyEvent(g, ev, apex)`) so the target id can be derived for the
`target → host` edge. Default `apex` to deriving from an existing `target:` node
if not passed (keeps the signature back-compatible for tests).

Test (`graph/patch.test.js`): start from `{nodes:[target], edges:[]}`, stream a
`tool_run` with `host:'api.x.com'` whose host node does not exist → result has a
`host:api.x.com` node, a `target → host` edge, a `host → tool_run` edge, and the
`tool_run` is **not** orphaned. Stream a second event on the same host → no
duplicate host node.

## Work item 2 — Legible edge semantics (`graph/layout.js`)

Three kinds, visually distinct and self-explaining (so a dashed line can never
again read as "interaction"):

| kind | meaning | style |
|---|---|---|
| `containment` | host owns event | thin grey, no arrow, no label |
| `sequence` | "then" — ran next on this host (temporal only) | dashed sky, arrow, faint `then` label |
| `causal` | real `parent` link (rare) | solid violet, arrow |

Add the `then` label to `sequence` edges in `layoutGraph` (ReactFlow edge
`label` + muted `labelStyle`). The *relation* is fully spelled out on click
(work item 4). No behavior change to which edges exist — only their rendering.

## Work item 3 — Flow horizontal storyline

### `flow/storyline.js` (new, pure, unit-tested) — replaces `flow/model.js`

`buildStoryline(events)` → `{ spine: [card], lanes: [{ host, cards: [card] }],
edges: [{ source, target, kind }] }`

- Sort events ascending by `ts` (events arrive newest-first; sort defensively).
- **Spine cards** (host-less / global): `recon_started` (first recon
  `phase_change` or `session_start`), `domains_listed` (when hosts first known /
  rank phase — card label `N domínios listados`), and terminal globals
  (`report`, `session_end`). Spine is lane index 0.
- **Lane per host**, first-appearance order. Each lane's cards = **one milestone
  card per (phase, stage)** seen for that host, in order:
  - a leading **domain card** `{ kind:'host', host }`,
  - then a card per phase the host went through (`triage`/`fingerprint`,
    `hunt`, `senior`/`consult`, `validate`), each carrying a rolled-up
    `subEvents` list and an `actions` count,
  - plus standalone milestone cards for `finding`, `decision`,
    `loop_detected`, `limit_hit` (these are individually meaningful).
- **Rollup:** `tool_run`, `tool_call`, `llm_call`, `reasoning` are NOT their own
  cards — each is attached to its enclosing phase card's `subEvents`. The card
  exposes `actions` (count) and keeps the raw sub-events for the explain layer.
- **Edges:** spine chain (`recon_started → domains_listed → …`); `domains_listed
  → <each lane's domain card>` (the fork); within a lane, consecutive cards
  chained `sequence`. A `finding` card may also link back to the spine/report
  (optional; keep simple — lane-internal chaining is enough for v1).
- Pure and deterministic: same events → same structure. No `ts` parse failure
  aborts the build (fall back to input order).

### `flow/laneLayout.js` (new, pure, unit-tested)

`layoutStoryline(storyline, { colW=260, laneH=110 })` → ReactFlow `{ nodes,
edges }`:

- `x = column * colW` where column = position along the lane (spine starts at
  col 0; a lane's domain card sits at col 1; subsequent phase cards at col 2,
  3, …). Columns are assigned per lane by card order.
- `y = laneIndex * laneH` (spine = lane 0). Lanes stay flat horizontal rows —
  this is the swimlane essence, kept, with cards instead of dots and no external
  label line.
- Nodes use `type:'card'` and carry `data` shaped like Map nodes so `NodeCard`
  renders them unchanged. Edges map `kind` → the same stroke palette as Map.
- No dagre — positions are deterministic from lane/column indices.

### `components/FlowView.jsx` (rewrite)

- Drops all SVG/glyph code and the `LANE_H/TOP/LEFT/GLYPH` constants.
- `const story = useMemo(() => buildStoryline(events), [events])`;
  `const view = useMemo(() => layoutStoryline(story), [story])`.
- Renders `<ReactFlow nodes={view.nodes} edges={view.edges}
  nodeTypes={{card: NodeCard}} fitView>` with `<Background>`, `<Controls>`,
  `<MiniMap>` — same chrome as Map.
- `onNodeClick` → `setSelected({...n.data, id:n.id})` → shared `DetailPanel`.
- Empty state ("waiting for activity…") when `story.lanes` and `story.spine` are
  both empty.

`flow/model.js` and `flow/model.test.js` are deleted.

## Work item 4 — Explanatory `DetailPanel` (shared, both pages)

### `explain.js` (new, pure, unit-tested)

`explain(node, { neighbors, subEvents })` → `{ headline, lines: [string],
quotes: [string], outcome }` — a deterministic narrative from existing data:

- **Milestone / phase card (Flow):** headline = `Hunting <host> (phase: <phase>)`
  or the milestone's semantic label. Lines: suspected classes (from triage
  detail), `N ações: <distinct tool names + exit summary>` from `subEvents`,
  senior advice quotes (`consult.detail.advice/reason`), latest `reasoning.summary`,
  and the outcome/lead (`→ led to: <finding> ✓/?`). This is exactly the accepted
  preview.
- **Raw node (Map):** headline = semantic label; lines explain the node **and
  its relation to neighbors** — `step <i>/<n> of <host> <phase> · after
  <prevLabel> (exit X) · before <nextLabel>`. `neighbors` (prev/next in the same
  host's `sequence` chain) are computed by the caller from the graph.
- Pure: no React, no fetch. Fully testable on plain objects.

### `components/DetailPanel.jsx` (rewrite)

- Replace the `FIELD_ORDER` / `Rows` field-and-JSON dump with a render of
  `explain(...)`: headline, narrative lines, quoted advice/reasoning, outcome.
- Keep the raw-detail `<pre>` JSON as a collapsible `▸ raw` fallback so nothing
  is hidden.
- Keep the existing `SteerForm` (host-scoped directive) at the bottom.
- Both `MapView` and `FlowView` pass the node + the neighbor/sub-event context
  the explainer needs (Map: derive prev/next from `sequenceEdges`; Flow:
  `card.subEvents` already attached by `buildStoryline`).

## Data flow

`screens/TargetDetail.jsx` already loads `events` (initial fetch + WS) and
`apex`. Wiring:
- `Flow` tab → `<FlowView events={events} apex={apex} />` (storyline self-built).
- `Map` tab → unchanged wiring; `applyEvent` now takes `apex`.
- Events arrive newest-first; `buildStoryline` sorts ascending, so arrival order
  is irrelevant.

## Testing

- `graph/patch.test.js`: orphan fix — streamed hosted event materializes host
  node + edges, no orphan; second same-host event makes no duplicate.
- `graph/layout.test.js`: `sequence` edges get the `then` label + dashed style;
  `causal` solid violet.
- `flow/storyline.test.js`: spine cards (recon_started, domains_listed); one
  lane per host with leading domain card; tool/llm/reasoning collapsed into the
  enclosing phase card's `subEvents` + `actions` count; finding/decision are
  standalone cards; fork edges from `domains_listed`; empty events → empty
  storyline.
- `flow/laneLayout.test.js`: spine at lane 0; each host on its own y; domain card
  at col 1; columns increase along a lane; node `data` shaped for `NodeCard`.
- `components/FlowView.test.jsx` (RTL): renders cards (not glyphs); clicking a
  card opens `DetailPanel`; empty state when no events.
- `explain.test.js`: milestone narrative includes suspected classes + action
  count + advice quote + outcome; raw-node narrative includes step i/n + prev +
  next.
- `components/DetailPanel.test.jsx`: renders explain headline/lines; raw JSON
  behind the collapsible; `SteerForm` present for hosted nodes.

## Files

New:
- `dashboard/frontend/src/flow/storyline.js` (+ `storyline.test.js`)
- `dashboard/frontend/src/flow/laneLayout.js` (+ `laneLayout.test.js`)
- `dashboard/frontend/src/explain.js` (+ `explain.test.js`)

Changed:
- `dashboard/frontend/src/graph/patch.js` — `applyEvent` ensures host node;
  takes `apex`.
- `dashboard/frontend/src/graph/layout.js` — `sequence`/`causal` edge labels +
  styles.
- `dashboard/frontend/src/components/FlowView.jsx` — rewrite to ReactFlow + cards.
- `dashboard/frontend/src/components/FlowView.test.jsx` — rewrite for cards.
- `dashboard/frontend/src/components/DetailPanel.jsx` — render `explain(...)`.
- `dashboard/frontend/src/components/DetailPanel.test.jsx` — explain assertions.
- `dashboard/frontend/src/components/MapView.jsx` — pass `apex` to `applyEvent`;
  pass neighbor context to `DetailPanel`.

Deleted:
- `dashboard/frontend/src/flow/model.js` + `model.test.js`.

## Out of scope (YAGNI)

- Real causal `parent` wiring in the orchestrator (still a separate effort; the
  storyline's lane chaining gives the flow without it).
- Backend `narrative` field / LLM-written summaries — explanation is synthesized
  on the frontend (locked decision 4).
- Two-tier inline accordion expansion of milestone cards (the shared
  `DetailPanel` covers drill-down; revisit only if click proves insufficient).
- Canvas/virtualization — milestone storyline is sparse by construction
  (hundreds of raw events collapse to tens of cards).
