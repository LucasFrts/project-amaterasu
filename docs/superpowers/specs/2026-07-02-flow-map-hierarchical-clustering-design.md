# Flow / Map hierarchical clustering (fix crash at large host counts)

Date: 2026-07-02
Status: approved design → implementation plan next

## Problem

`FlowView` (`flow/storyline.js` + `flow/laneLayout.js`) and `MapView`
(`graph/patch.js` + `graph/layout.js`) each render **one ReactFlow card per
event/host lane**, uncapped, with no viewport culling. This was fine at the
scale both were designed/tested against (airbnb.com: 1673 events; the
2026-06-30 flow/map redesign explicitly deferred virtualization: "revisit
only if a run produces thousands of *work* events").

TikTok now produces that scale: **11,736 events across 697 unique hosts**
(vs. snapchat 2,368, airbnb 1,673). `buildStoryline` emits ~1 domain card +
N phase cards per host → thousands of ReactFlow nodes; `sequenceEdges` +
per-lane `fork`/`sequence` edges add thousands more. Rendered at once with
no culling, the analyst's screenshot shows a solid vertical band of
overlapping blue edges and the tab freezes/crashes on both Flow and Map.

Root cause is structural (unbounded 1:1 event/host → DOM node mapping), not
a tuning problem — raising a cap just moves the crash threshold.

## Decision (locked with user)

Hierarchical collapse, **3 tiers**, shared logic/visual language across Flow
and Map:

- **Tier 1 (default view)**: only root/apex domains render (tiktok: 12
  roots, not 697 hosts). Collapsed card, aggregate badge.
- **Tier 2 (on expand a root)**: that root's subdomain hosts render as
  collapsed host-cards (no phase cards yet) — capped at 50 visible by
  default, prioritized `findings>0` → `running` → `done`/`error`; overflow
  becomes a "+N more → search" affordance card instead of rendering all.
- **Tier 3 (on click a host-card)**: side panel (reuse existing
  `DetailPanel`) shows that single host's full per-phase timeline. Canvas
  never reflows for this — it's a side panel, not new canvas nodes.

Plus a **global search/filter** (hostname substring + status/findings
filter) that jumps straight to tier 3 for a match, auto-expanding its root
ancestor along the way, with a transient amber pulse on the matched card so
the analyst's eye finds it.

Plus a **free safety net**: enable ReactFlow's built-in
`onlyRenderVisibleElements` on both Flow and Map, so even a fully-expanded
root with hundreds of children doesn't pay full render cost off-screen.

## Why this over alternatives

- **Quick clamp (cap N nodes, paginate)**: stops the crash but keeps the
  "wall of same-looking cards" UX problem and doesn't fix the edge-count
  explosion (still draws sequence edges for whatever subset is shown).
  Rejected — doesn't serve "melhor disposição das informações".
- **Cluster by phase/status bucket**: good for a macro dashboard, but loses
  per-host sequence/order, which is what an analyst needs when drilling into
  a specific host's story. Rejected as primary; tier-1 badge line already
  gives a phase/status summary without losing per-host drill-down.
- **Pure virtualization (viewport culling), same 1:1 node mapping**: reduces
  paint cost but the underlying node/edge *count* (11k+) still lives in
  ReactFlow's internal state/layout computation, which is itself where a lot
  of the freeze comes from (layout algorithms, minimap, edge routing all
  still run over the full set). Kept only as a supplementary safety net, not
  the fix.

## Data model changes

### New pure aggregation layer (mirrors existing `buildStoryline` pattern)

`flow/clusterModel.js` (new) — `buildClusterView(events, { expandedRoots,
expandedHosts })` → `{ roots: [...], hostsByRoot: Map, edges }`

- Reuses `storyline.js`'s existing parent/child host-hierarchy logic
  (`parentOf`, `depthOf`) — do not duplicate; export and share it.
- `roots[]`: one entry per root host, `{ id, host, status, findingsCount,
  doneCount, runningCount, errCount, hostCount }` — all derived by folding
  over that root's subtree's events (existing per-event `type`/`phase`
  already carries what's needed; no new event fields required).
- `hostsByRoot.get(rootId)`: sorted-by-priority list of `{ id, host, status,
  lastPhase, lastActionCount }` for that root's descendants, capped/sliced to
  50 in the *view* layer (the model returns the full sorted list; slicing
  is a presentation concern so search can still reach past 50).
- `status` derivation priority (for dot/ring color, both tiers): `finding`
  (unconfirmed) > `err`/`limit_hit` > `running` > `finding` (confirmed) >
  `done`. Same priority order used for card ring class lookup.

`MapView` gets the equivalent via a new `graph/clusterModel.js` (same shape)
operating over `graph.nodes`/`graph.edges` instead of raw `events` — Map's
source of truth stays `applyEvent`'s incremental graph (unchanged), the
cluster view is a derived `useMemo` on top, same as Flow keeps `buildStoryline`
underneath its own cluster layer. No backend/API changes.

### Tier-3 single-host timeline

Reuses `buildStoryline` filtered to one host's events (already how
`storyline.js` iterates `hostEvents = sorted.filter(e => e.host === host)`
internally) — extract that inner loop into an exported `buildHostTimeline(
events, host)` so tier 3 can call it directly on ~10-50 events instead of
building the whole storyline.

## Component changes

### `components/nodes/NodeCard.jsx`

- New `NODE_STYLE` entries: `root_cluster` (ring `border-cyan-500`, dot per
  status priority above), `host_cluster` (same, smaller), plus new `err`
  status color `border-rose-500` / `bg-rose-400` reused by both.
- New card body variant for `root_cluster`/`host_cluster` types: dot +
  title + one compact stat line (only non-zero stats shown), chevron prefix
  (`▸`/`▾`) for `root_cluster` to signal expand/collapse affordance.
- `active` (search-hit pulse) reuses the existing `active` prop treatment
  already in `NodeCard`, just also applicable to cluster types.

### `components/FlowView.jsx`

- Replace direct `buildStoryline`+`layoutStoryline` render with cluster view:
  `useMemo(buildClusterView(events, {expandedRoots, expandedHosts}))` →
  layout only tier-1 rows always, tier-2 rows for expanded roots, never
  tier-3 (that's the side panel).
- `expandedRoots`/`expandedHosts`: `useState(new Set())`, toggled by
  `root_cluster` card clicks (does not open panel) vs. `host_cluster` card
  clicks (opens panel via existing `selected` state, no expand toggle).
- New `<SearchBar>` (small new component) above canvas: text input + status
  filter chips (running/done/error/findings). On submit/enter with exactly
  one match, auto-add its root to `expandedRoots`, `setSelected` to open
  tier 3, and set a `pulseId` state consumed by `NodeCard` for the ~1.5s
  amber outline (timeout clears it).
- Add `onlyRenderVisibleElements` prop to `<ReactFlow>`.

### `components/MapView.jsx`

- Same `expandedRoots`/`expandedHosts`/search wiring, driven by the new
  `graph/clusterModel.js` instead of raw `graph`. Existing per-type
  `hidden` toggle chips (`llm_call`, `tool_call`, etc.) become irrelevant
  inside tier 1/2 (those event types never surface above tier 3) — keep the
  toggle row but scope it to the tier-3 panel's `buildHostTimeline` output
  instead of the canvas.
- Add `onlyRenderVisibleElements` prop.
- `neighborsOf` (host prev/next chain) still works unchanged — it already
  operates on a single host's events.

### `flow/laneLayout.js` / `graph/layout.js`

- Tier-1 layout: one row per root, simple vertical stack (or single grid),
  no lane math needed since there's no per-host phase-card column anymore
  at this level.
- Tier-2 layout: when a root is expanded, its host-cards render as a
  horizontal strip (or wrapped grid) directly under/right of that root
  card — capped-count means this is bounded to ≤51 cards (50 + overflow
  card), no dynamic reflow of *other* roots' rows.

## Edges

- Tier1↔Tier1: **none** (roots are independent; this alone removes the
  "solid blue block" — that band was thousands of near-parallel
  `fork`/`sequence` edges fanning out from the old single `domains` spine
  node).
- Tier1→Tier2 (only for expanded roots): `fork` style, dashed cyan
  `#0ea5e9`, same as today — bounded to ≤50 per expanded root.
- Tier2 siblings: **no edges** — sequencing removed from canvas entirely,
  shown only inside the tier-3 side panel's per-host timeline (which is what
  `buildHostTimeline` is for).

## Testing

- `flow/clusterModel.test.js`: root/child aggregation counts match a
  synthetic event set; status priority resolves correctly (finding beats
  running beats done); empty events → empty roots.
- `flow/storyline.test.js`: extend/add case for `buildHostTimeline` — same
  output as filtering the existing storyline output to one host.
- `graph/clusterModel.test.js`: mirrors the flow test, built over
  `graph.nodes`/`edges` shape instead.
- `components/FlowView.test.jsx`: renders only root cards by default (no
  per-host cards until expand); clicking a root reveals ≤50 host cards +
  overflow card when >50; clicking a host card opens `DetailPanel` without
  changing which roots are expanded; search jump expands the right root and
  sets pulse.
- `components/MapView.test.jsx`: same shape, driven by graph state incl. one
  incremental SSE `applyEvent` update that should update an already-rendered
  root's badge counts without adding new canvas nodes while collapsed.
- `components/nodes/NodeCard.test.jsx`: `root_cluster`/`host_cluster` stat
  line renders only non-zero stats; err status maps to rose ring.

## Files

New:
- `dashboard/frontend/src/flow/clusterModel.js` (+ test)
- `dashboard/frontend/src/graph/clusterModel.js` (+ test)
- `dashboard/frontend/src/components/SearchBar.jsx` (+ test, shared by Flow/Map)

Changed:
- `dashboard/frontend/src/flow/storyline.js` (extract/export
  `buildHostTimeline`, export `parentOf`/`depthOf` hierarchy helpers for
  reuse by `clusterModel.js`).
- `dashboard/frontend/src/flow/laneLayout.js` (tier-1/tier-2 layout modes).
- `dashboard/frontend/src/graph/layout.js` (tier-1/tier-2 layout modes).
- `dashboard/frontend/src/components/FlowView.jsx` (cluster view wiring,
  expand state, search, `onlyRenderVisibleElements`).
- `dashboard/frontend/src/components/MapView.jsx` (same, over
  `graph/clusterModel.js`; move type-toggle chips to scope the tier-3 panel).
- `dashboard/frontend/src/components/nodes/NodeCard.jsx` (cluster card
  variants, err status color, pulse-on-search-hit).

## Out of scope (YAGNI)

- Backend/API changes — all aggregation is frontend-derived from existing
  `events`/`graph` payloads; `agent/graph.py` untouched.
- Persisting expand/search state across navigation (resets on tab switch —
  acceptable; revisit only if analysts complain about re-expanding after
  every tab flip).
- A 4th tier or deeper sub-clustering within tier 2 (e.g. clustering by
  phase within a root's 50+ children) — the "+N more → search" affordance
  covers the overflow case without adding another visual layer.
- Canvas-level (react-window-style) virtualization of tier-2 rows — capping
  at 50 + `onlyRenderVisibleElements` is sufficient; only revisit if a
  single root's subtree itself exceeds hundreds of hosts.
