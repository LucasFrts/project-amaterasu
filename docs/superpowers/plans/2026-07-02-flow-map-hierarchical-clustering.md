# Flow/Map Hierarchical Clustering Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Stop Flow/Map from crashing on large targets (TikTok: 697 hosts, 11,736 events) by replacing the current 1-card-per-event/host render with a 3-tier collapse (root domains → subdomain list on expand → per-host timeline in a side panel).

**Architecture:** Two new pure aggregation modules (`flow/clusterModel.js`, `graph/clusterModel.js`) fold raw events/graph into `{ roots, hostsByRoot, hostToRoot }`. A single shared `clusterLayout.js` turns that into ReactFlow nodes/edges (both modules return the same shape). `NodeCard` gets new `root_cluster`/`host_cluster`/`overflow` render branches. `DetailPanel` gets a `host_timeline` branch for the tier-3 side panel. `FlowView`/`MapView` are rewired to use these instead of the old full-storyline / raw-graph render.

**Tech Stack:** React, ReactFlow, Vitest + React Testing Library. No new dependencies.

## Global Constraints

- All aggregation is pure/frontend-only — no backend/API changes (per spec's "Out of scope").
- Tier-2 host lists cap at 50 visible entries per expanded root (`HOST_CAP = 50`); overflow becomes a single "+N more → search" card, never rendered individually.
- Status priority (highest wins when folding many events/hosts into one bucket), used everywhere a dot/ring color is picked: `finding_unconfirmed` > `err` > `running` > `finding_confirmed` > `done`.
- Tier-1↔Tier-1: no edges. Tier-1→Tier-2: only for expanded roots, dashed cyan `#0ea5e9`. Tier-2 siblings: no edges (sequencing lives only in the tier-3 panel).
- Enable ReactFlow's `onlyRenderVisibleElements` on both `FlowView` and `MapView` canvases.
- Run tests from `dashboard/frontend/`: `npx vitest run <path>`.

---

### Task 1: `clusterStatus.js` — shared status-priority folding

**Files:**
- Create: `dashboard/frontend/src/clusterStatus.js`
- Test: `dashboard/frontend/src/clusterStatus.test.js`

**Interfaces:**
- Produces: `STATUS_ORDER: string[]`, `STATUS_RANK: {[status]: number}`, `worseOf(a, b) -> status`, `hostStatus(events, isActive, {type, detail} = {}) -> status`. `events` is any array of `{type, ...}`-shaped items; `detail` accessor defaults to `(e) => e.detail` (flow events use `.detail`, graph nodes will pass `(n) => n.data`).

- [ ] **Step 1: Write the failing test**

```js
// dashboard/frontend/src/clusterStatus.test.js
import { describe, it, expect } from 'vitest'
import { hostStatus, worseOf, STATUS_RANK } from './clusterStatus'

describe('clusterStatus', () => {
  it('ranks finding_unconfirmed above everything', () => {
    expect(worseOf('finding_unconfirmed', 'err')).toBe('finding_unconfirmed')
    expect(worseOf('err', 'running')).toBe('err')
    expect(worseOf('running', 'finding_confirmed')).toBe('running')
    expect(worseOf('finding_confirmed', 'done')).toBe('finding_confirmed')
  })

  it('hostStatus starts at running when the host is active, done otherwise', () => {
    expect(hostStatus([], true)).toBe('running')
    expect(hostStatus([], false)).toBe('done')
  })

  it('hostStatus escalates on an unconfirmed finding regardless of activity', () => {
    const events = [{ type: 'finding', detail: { confirmed: false } }]
    expect(hostStatus(events, false)).toBe('finding_unconfirmed')
  })

  it('hostStatus escalates on limit_hit/loop_detected to err', () => {
    expect(hostStatus([{ type: 'limit_hit', detail: {} }], false)).toBe('err')
    expect(hostStatus([{ type: 'loop_detected', detail: {} }], false)).toBe('err')
  })

  it('supports a custom detail accessor (graph nodes use .data not .detail)', () => {
    const nodes = [{ type: 'finding', data: { confirmed: true } }]
    expect(hostStatus(nodes, false, { detail: (n) => n.data })).toBe('finding_confirmed')
  })

  it('STATUS_RANK orders every bucket distinctly', () => {
    const ranks = Object.values(STATUS_RANK)
    expect(new Set(ranks).size).toBe(ranks.length)
  })
})
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd dashboard/frontend && npx vitest run src/clusterStatus.test.js`
Expected: FAIL — `Cannot find module './clusterStatus'`

- [ ] **Step 3: Write the implementation**

```js
// dashboard/frontend/src/clusterStatus.js
// Shared status-priority folding used by both flow/clusterModel.js and
// graph/clusterModel.js to reduce many events (or many hosts) down to one
// "most attention-worthy" bucket for a cluster card's dot/ring color.
export const STATUS_ORDER = ['finding_unconfirmed', 'err', 'running', 'finding_confirmed', 'done']
export const STATUS_RANK = Object.fromEntries(STATUS_ORDER.map((s, i) => [s, STATUS_ORDER.length - i]))

export function worseOf(a, b) {
  return STATUS_RANK[a] >= STATUS_RANK[b] ? a : b
}

function eventStatus(type, detail) {
  if (type === 'finding') return detail?.confirmed ? 'finding_confirmed' : 'finding_unconfirmed'
  if (type === 'limit_hit' || type === 'loop_detected') return 'err'
  return null
}

// events: flow events ({type, detail}) or graph nodes ({type, data}) — pass
// { detail: (e) => e.data } to fold graph nodes instead of the flow default.
export function hostStatus(events, isActive, { type = (e) => e.type, detail = (e) => e.detail } = {}) {
  let best = isActive ? 'running' : 'done'
  for (const e of events) {
    const s = eventStatus(type(e), detail(e))
    if (s) best = worseOf(best, s)
  }
  return best
}
```

- [ ] **Step 4: Run test to verify it passes**

Run: `cd dashboard/frontend && npx vitest run src/clusterStatus.test.js`
Expected: PASS (6 tests)

- [ ] **Step 5: Commit**

```bash
git add dashboard/frontend/src/clusterStatus.js dashboard/frontend/src/clusterStatus.test.js
git commit -m "feat(dashboard): add shared cluster status-priority folding"
```

---

### Task 2: Refactor `flow/storyline.js` — extract `buildHostHierarchy` + `buildHostTimeline`

Replaces the whole-run `buildStoryline` (spine + all-lanes + fan-out edges,
which is exactly what produced the crash) with two smaller pure functions
that the new cluster models and the tier-3 panel need. `buildStoryline` and
`flow/laneLayout.js`'s `layoutStoryline` are deleted in this task — nothing
outside `FlowView.jsx`/their own tests calls them, and `FlowView.jsx` is
rewired off them in Task 9.

**Files:**
- Modify: `dashboard/frontend/src/flow/storyline.js` (replace entire contents)
- Delete: `dashboard/frontend/src/flow/laneLayout.js`
- Delete: `dashboard/frontend/src/flow/laneLayout.test.js`
- Modify: `dashboard/frontend/src/flow/storyline.test.js` (replace entire contents)

**Interfaces:**
- Produces: `buildHostHierarchy(hostOrder: string[]) -> { parent: Map<host,host|null>, depthOf(host) -> number, children: Map<host,host[]>, roots: host[] }`. `buildHostTimeline(events, host) -> { host, cards: Card[] }` where `Card = { id, type, host, phase, label, actions, subEvents, detail }` (same shape `buildStoryline` used to emit per lane, `type: 'host'` first).

- [ ] **Step 1: Write the failing test**

```js
// dashboard/frontend/src/flow/storyline.test.js (replaces existing file)
import { describe, it, expect } from 'vitest'
import { buildHostHierarchy, buildHostTimeline } from './storyline'

describe('buildHostHierarchy', () => {
  it('treats a host with no dot-boundary parent as a root', () => {
    const h = buildHostHierarchy(['a.x', 'b.x'])
    expect(h.roots.slice().sort()).toEqual(['a.x', 'b.x'])
  })

  it('nests a subdomain under its parent domain', () => {
    const h = buildHostHierarchy(['shop.io', 'api.shop.io'])
    expect(h.roots).toEqual(['shop.io'])
    expect(h.parent.get('api.shop.io')).toBe('shop.io')
    expect(h.children.get('shop.io')).toEqual(['api.shop.io'])
    expect(h.depthOf('api.shop.io')).toBe(1)
    expect(h.depthOf('shop.io')).toBe(0)
  })

  it('picks the longest matching suffix as parent when multiple ancestors exist', () => {
    const h = buildHostHierarchy(['x.com', 'shop.x.com', 'api.shop.x.com'])
    expect(h.parent.get('api.shop.x.com')).toBe('shop.x.com')
    expect(h.depthOf('api.shop.x.com')).toBe(2)
  })
})

describe('buildHostTimeline', () => {
  const T = (s) => `2026-07-02T00:00:${String(s).padStart(2, '0')}Z`
  const EV = [
    { id: 'e0', ts: T(0), host: 'api.x', phase: 'recon', type: 'phase_change', detail: {} },
    { id: 'e1', ts: T(1), host: 'api.x', phase: 'recon', type: 'tool_run', detail: { tool: 'subfinder', exit: 0 } },
    { id: 'e2', ts: T(2), host: 'api.x', phase: 'hunt', type: 'phase_change', detail: {} },
    { id: 'e3', ts: T(3), host: 'api.x', phase: 'hunt', type: 'tool_run', detail: { tool: 'nuclei', exit: 0 } },
    { id: 'e4', ts: T(4), host: 'api.x', phase: 'hunt', type: 'finding', detail: { vuln_class: 'ssrf', confirmed: true } },
    { id: 'other', ts: T(5), host: 'cdn.x', phase: 'recon', type: 'tool_run', detail: { tool: 'httpx' } },
  ]

  it('starts with a host card, then chronological milestone cards for that host only', () => {
    const t = buildHostTimeline(EV, 'api.x')
    expect(t.cards[0]).toMatchObject({ type: 'host', host: 'api.x' })
    expect(t.cards.map((c) => c.type)).toEqual(['host', 'phase', 'phase', 'finding'])
    expect(t.cards.every((c) => c.host === 'api.x')).toBe(true)
  })

  it('collapses tool/reasoning into the enclosing phase card', () => {
    const t = buildHostTimeline(EV, 'api.x')
    const hunt = t.cards.find((c) => c.type === 'phase' && c.phase === 'hunt')
    expect(hunt.actions).toBe(1)
    expect(hunt.label).toMatch(/hunt/i)
  })

  it('returns just the host card for a host with no events', () => {
    const t = buildHostTimeline(EV, 'ghost.x')
    expect(t.cards).toHaveLength(1)
    expect(t.cards[0].type).toBe('host')
  })
})
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd dashboard/frontend && npx vitest run src/flow/storyline.test.js`
Expected: FAIL — `buildHostHierarchy`/`buildHostTimeline` are not exported (old file still exports `buildStoryline`)

- [ ] **Step 3: Write the implementation**

```js
// dashboard/frontend/src/flow/storyline.js (replaces entire file)
// Pure: per-host event folding shared by the Flow tier-3 timeline
// (buildHostTimeline) and the flow/graph cluster models (buildHostHierarchy).
const INFRA = new Set(['session_start', 'session_end', 'heartbeat'])
const ROLLUP = new Set(['tool_run', 'tool_call', 'llm_call', 'reasoning', 'triage_batch'])
const STANDALONE = new Set(['finding', 'decision', 'consult', 'loop_detected', 'limit_hit'])

const tsKey = (e) => e.ts ?? ''

function phaseLabel(phase, actions) {
  const name = (phase || 'fase')
  const cap = name.charAt(0).toUpperCase() + name.slice(1)
  return actions ? `${cap} · ${actions} ações` : cap
}

function standaloneLabel(e) {
  const d = e.detail || {}
  switch (e.type) {
    case 'finding': return `${d.vuln_class || 'finding'} ${d.confirmed ? '✓' : '?'}`
    case 'decision': return `decisão: ${d.summary || d.choice || ''}`.trim()
    case 'consult': return `consult: ${d.reason || ''}`.trim()
    case 'loop_detected': return 'loop detectado'
    case 'limit_hit': return 'limite de token'
    default: return e.type
  }
}

// Fold one host's chronologically-sorted events into milestone cards: tool/
// llm/reasoning noise collapses into the enclosing phase card; finding/
// decision/consult/loop/limit events stand alone.
function hostCardsFrom(hostEvents, host) {
  const cards = []
  let phaseCard = null
  for (const e of hostEvents) {
    if (STANDALONE.has(e.type)) {
      phaseCard = null
      cards.push({ id: e.id, type: e.type, host, phase: e.phase || null,
        label: standaloneLabel(e), actions: 0, subEvents: [], detail: e.detail || {} })
      continue
    }
    if (e.type === 'phase_change') { phaseCard = null; continue }
    if (ROLLUP.has(e.type)) {
      const phase = e.phase || 'fase'
      if (!phaseCard || phaseCard.phase !== phase) {
        phaseCard = { id: `p:${host}:${phase}:${e.id}`, type: 'phase', host, phase,
          label: phaseLabel(phase, 0), actions: 0, subEvents: [], detail: {} }
        cards.push(phaseCard)
      }
      phaseCard.subEvents.push(e)
      phaseCard.actions = phaseCard.subEvents.length
      phaseCard.label = phaseLabel(phase, phaseCard.actions)
    }
  }
  return cards
}

// A host's parent is the longest other host that is a dot-boundary suffix of
// it; hosts with no such parent are roots. hostOrder is the full flat list of
// hosts (any order) discovered in an event set.
export function buildHostHierarchy(hostOrder) {
  const parentOf = (h) => {
    let best = null
    for (const o of hostOrder) {
      if (o !== h && h.endsWith('.' + o) && (!best || o.length > best.length)) best = o
    }
    return best
  }
  const parent = new Map(hostOrder.map((h) => [h, parentOf(h)]))
  const depthCache = new Map()
  const depthOf = (h) => {
    if (depthCache.has(h)) return depthCache.get(h)
    const p = parent.get(h)
    const d = p ? depthOf(p) + 1 : 0
    depthCache.set(h, d)
    return d
  }
  const children = new Map(hostOrder.map((h) => [h, []]))
  const roots = []
  for (const h of hostOrder) {
    const p = parent.get(h)
    if (p && children.has(p)) children.get(p).push(h)
    else roots.push(h)
  }
  return { parent, depthOf, children, roots }
}

// One host's full milestone timeline (host card + its phase/standalone
// cards), sorted chronologically. Used by the Flow tier-3 side panel — cheap,
// scoped to a single host's events instead of the whole run.
export function buildHostTimeline(events, host) {
  const sorted = [...(events || [])]
    .filter((e) => e && e.id && e.host === host && !INFRA.has(e.type))
    .sort((a, b) => (tsKey(a) > tsKey(b) ? 1 : tsKey(a) < tsKey(b) ? -1 : 0))
  const cards = [
    { id: `h:${host}`, type: 'host', host, phase: null, label: host, actions: 0, subEvents: [], detail: {} },
    ...hostCardsFrom(sorted, host),
  ]
  return { host, cards }
}
```

Delete the two obsolete files:

```bash
rm dashboard/frontend/src/flow/laneLayout.js dashboard/frontend/src/flow/laneLayout.test.js
```

- [ ] **Step 4: Run test to verify it passes**

Run: `cd dashboard/frontend && npx vitest run src/flow/storyline.test.js`
Expected: PASS (6 tests). Note `FlowView.jsx` still imports the now-deleted
`buildStoryline`/`layoutStoryline` at this point in the plan — that's fixed
in Task 9. Don't run the full suite yet; it will show `FlowView.test.jsx`
failures until then.

- [ ] **Step 5: Commit**

```bash
git add dashboard/frontend/src/flow/storyline.js dashboard/frontend/src/flow/storyline.test.js
git rm dashboard/frontend/src/flow/laneLayout.js dashboard/frontend/src/flow/laneLayout.test.js
git commit -m "refactor(dashboard): replace buildStoryline with buildHostHierarchy + buildHostTimeline"
```

---

### Task 3: `flow/clusterModel.js` — tier-1/tier-2 aggregation for Flow

**Files:**
- Create: `dashboard/frontend/src/flow/clusterModel.js`
- Test: `dashboard/frontend/src/flow/clusterModel.test.js`

**Interfaces:**
- Consumes: `buildHostHierarchy`, `buildHostTimeline` from `./storyline` (Task 2); `hostStatus`, `worseOf`, `STATUS_RANK` from `../clusterStatus` (Task 1).
- Produces: `buildClusterView(events, { expandedRoots: Set<string> } = {}) -> { roots: RootCard[], hostsByRoot: Map<rootId, HostCard[]>, hostCap: number, hostToRoot: Map<host,rootId> }` where `RootCard = { id: 'root:'+host, host, status, hostCount, findingsCount, doneCount, runningCount, errCount }` and `HostCard = { id: 'h:'+host, host, status, lastLabel }`.

- [ ] **Step 1: Write the failing test**

```js
// dashboard/frontend/src/flow/clusterModel.test.js
import { describe, it, expect } from 'vitest'
import { buildClusterView } from './clusterModel'

const T = (s) => `2026-07-02T00:00:${String(s).padStart(2, '0')}Z`
const EV = [
  { id: 'e1', ts: T(1), host: 'a.tiktok.com', phase: 'triage', type: 'tool_run', detail: { tool: 'httpx' } },
  { id: 'e2', ts: T(2), host: 'sub.a.tiktok.com', phase: 'triage', type: 'tool_run', detail: { tool: 'httpx' } },
  { id: 'e3', ts: T(3), host: 'b.tiktok.com', phase: 'hunt', type: 'finding', detail: { vuln_class: 'ssrf', confirmed: false } },
]

describe('buildClusterView (flow)', () => {
  it('groups hosts under their root domain', () => {
    const view = buildClusterView(EV, {})
    expect(view.roots.map((r) => r.host).sort()).toEqual(['a.tiktok.com', 'b.tiktok.com'])
    const rootA = view.roots.find((r) => r.host === 'a.tiktok.com')
    expect(rootA.hostCount).toBe(2) // a.tiktok.com + sub.a.tiktok.com
  })

  it('does not compute hostsByRoot for a collapsed root', () => {
    const view = buildClusterView(EV, { expandedRoots: new Set() })
    expect(view.hostsByRoot.size).toBe(0)
  })

  it('lists subdomains for an expanded root, sorted worst-status first', () => {
    const view = buildClusterView(EV, { expandedRoots: new Set(['root:a.tiktok.com']) })
    const hosts = view.hostsByRoot.get('root:a.tiktok.com')
    expect(hosts.map((h) => h.host)).toEqual(['sub.a.tiktok.com'])
  })

  it('escalates root status to finding_unconfirmed when a descendant has one', () => {
    const view = buildClusterView(EV, {})
    const rootB = view.roots.find((r) => r.host === 'b.tiktok.com')
    expect(rootB.status).toBe('finding_unconfirmed')
    expect(rootB.findingsCount).toBe(1)
  })

  it('maps every host to its root via hostToRoot regardless of expand state', () => {
    const view = buildClusterView(EV, {})
    expect(view.hostToRoot.get('sub.a.tiktok.com')).toBe('root:a.tiktok.com')
    expect(view.hostToRoot.get('b.tiktok.com')).toBe('root:b.tiktok.com')
  })

  it('returns an empty view for no events', () => {
    const view = buildClusterView([], {})
    expect(view.roots).toEqual([])
    expect(view.hostsByRoot.size).toBe(0)
    expect(view.hostToRoot.size).toBe(0)
  })
})
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd dashboard/frontend && npx vitest run src/flow/clusterModel.test.js`
Expected: FAIL — `Cannot find module './clusterModel'`

- [ ] **Step 3: Write the implementation**

```js
// dashboard/frontend/src/flow/clusterModel.js
// Pure: events -> tier-1 (root domains) + tier-2 (per-expanded-root
// subdomain list) cluster aggregates for Flow. Full per-host detail is never
// computed here — that's storyline.buildHostTimeline, called only for the
// tier-3 panel (see FlowView.jsx).
import { buildHostHierarchy, buildHostTimeline } from './storyline'
import { hostStatus, worseOf, STATUS_RANK } from '../clusterStatus'

const HOST_CAP = 50

const tsKey = (e) => e.ts ?? ''

function emptyView() {
  return { roots: [], hostsByRoot: new Map(), hostCap: HOST_CAP, hostToRoot: new Map() }
}

export function buildClusterView(events, { expandedRoots = new Set() } = {}) {
  const sorted = [...(events || [])].filter((e) => e && e.id)
    .sort((a, b) => (tsKey(a) > tsKey(b) ? 1 : tsKey(a) < tsKey(b) ? -1 : 0))
  const hostOrder = []
  const seenHost = new Set()
  for (const e of sorted) {
    if (e.host && !seenHost.has(e.host)) { seenHost.add(e.host); hostOrder.push(e.host) }
  }
  if (!hostOrder.length) return emptyView()

  const { roots: rootHosts, children } = buildHostHierarchy(hostOrder)

  let activeHost = null
  for (let i = sorted.length - 1; i >= 0; i--) {
    if (sorted[i].host) { activeHost = sorted[i].host; break }
  }

  const eventsByHost = new Map(hostOrder.map((h) => [h, []]))
  for (const e of sorted) if (e.host) eventsByHost.get(e.host).push(e)

  const subtreeOf = new Map()
  const collectSubtree = (h) => {
    const list = [h]
    for (const c of children.get(h) || []) list.push(...collectSubtree(c))
    subtreeOf.set(h, list)
    return list
  }
  rootHosts.forEach(collectSubtree)

  const hostToRoot = new Map()
  for (const rootHost of rootHosts) {
    for (const h of subtreeOf.get(rootHost)) hostToRoot.set(h, `root:${rootHost}`)
  }

  const roots = rootHosts.map((host) => {
    const subtree = subtreeOf.get(host)
    let status = 'done', findingsCount = 0, doneCount = 0, runningCount = 0, errCount = 0
    for (const h of subtree) {
      const s = hostStatus(eventsByHost.get(h) || [], h === activeHost)
      status = worseOf(status, s)
      if (s === 'finding_unconfirmed' || s === 'finding_confirmed') findingsCount++
      else if (s === 'err') errCount++
      else if (s === 'running') runningCount++
      else doneCount++
    }
    return { id: `root:${host}`, host, status, hostCount: subtree.length,
      findingsCount, doneCount, runningCount, errCount }
  })

  const hostsByRoot = new Map()
  for (const rootHost of rootHosts) {
    const rootId = `root:${rootHost}`
    if (!expandedRoots.has(rootId)) continue
    const subtree = subtreeOf.get(rootHost).filter((h) => h !== rootHost)
    const entries = subtree.map((host) => {
      const hostEvents = eventsByHost.get(host) || []
      const status = hostStatus(hostEvents, host === activeHost)
      const timeline = buildHostTimeline(events, host)
      const lastCard = timeline.cards.length > 1 ? timeline.cards[timeline.cards.length - 1] : null
      return { id: `h:${host}`, host, status, lastLabel: lastCard ? lastCard.label : 'sem eventos' }
    })
    entries.sort((a, b) => STATUS_RANK[b.status] - STATUS_RANK[a.status])
    hostsByRoot.set(rootId, entries)
  }

  return { roots, hostsByRoot, hostCap: HOST_CAP, hostToRoot }
}
```

- [ ] **Step 4: Run test to verify it passes**

Run: `cd dashboard/frontend && npx vitest run src/flow/clusterModel.test.js`
Expected: PASS (6 tests)

- [ ] **Step 5: Commit**

```bash
git add dashboard/frontend/src/flow/clusterModel.js dashboard/frontend/src/flow/clusterModel.test.js
git commit -m "feat(dashboard): add flow/clusterModel — tier-1/tier-2 aggregation for Flow"
```

---

### Task 4: `graph/clusterModel.js` — tier-1/tier-2 aggregation for Map

**Files:**
- Create: `dashboard/frontend/src/graph/clusterModel.js`
- Test: `dashboard/frontend/src/graph/clusterModel.test.js`

**Interfaces:**
- Consumes: `hostStatus`, `worseOf`, `STATUS_RANK` from `../clusterStatus` (Task 1); `semanticLabel` from `../components/nodes/NodeCard` (existing export, unchanged by Task 6).
- Produces: `buildClusterView(graph: {nodes, edges}, { expandedRoots } = {}) -> { roots, hostsByRoot, hostCap, hostToRoot }` — **same shape as Task 3's `flow/clusterModel.js`**, operating over `graph.nodes` (`{id, type, host, ts, phase, data}`, per `graph/patch.js::eventToNode`) instead of raw events.

- [ ] **Step 1: Write the failing test**

```js
// dashboard/frontend/src/graph/clusterModel.test.js
import { describe, it, expect } from 'vitest'
import { buildClusterView } from './clusterModel'

const G = {
  nodes: [
    { id: 'target:tiktok.com', type: 'target' },
    { id: 'host:a.tiktok.com', type: 'host', host: 'a.tiktok.com' },
    { id: 'e1', type: 'tool_run', host: 'a.tiktok.com', ts: '2026-07-02T00:00:01Z', data: { tool: 'httpx' } },
    { id: 'host:sub.a.tiktok.com', type: 'host', host: 'sub.a.tiktok.com' },
    { id: 'e2', type: 'tool_run', host: 'sub.a.tiktok.com', ts: '2026-07-02T00:00:02Z', data: { tool: 'httpx' } },
    { id: 'host:b.tiktok.com', type: 'host', host: 'b.tiktok.com' },
    { id: 'e3', type: 'finding', host: 'b.tiktok.com', ts: '2026-07-02T00:00:03Z', data: { vuln_class: 'ssrf', confirmed: false } },
  ],
  edges: [],
}

describe('buildClusterView (graph)', () => {
  it('groups hosts under their root domain, ignoring structural target/host nodes', () => {
    const view = buildClusterView(G, {})
    expect(view.roots.map((r) => r.host).sort()).toEqual(['a.tiktok.com', 'b.tiktok.com'])
    const rootA = view.roots.find((r) => r.host === 'a.tiktok.com')
    expect(rootA.hostCount).toBe(2)
  })

  it('escalates root status from a descendant finding', () => {
    const view = buildClusterView(G, {})
    const rootB = view.roots.find((r) => r.host === 'b.tiktok.com')
    expect(rootB.status).toBe('finding_unconfirmed')
  })

  it("lists an expanded root's subdomains with a semantic last-action label", () => {
    const view = buildClusterView(G, { expandedRoots: new Set(['root:a.tiktok.com']) })
    const hosts = view.hostsByRoot.get('root:a.tiktok.com')
    expect(hosts).toHaveLength(1)
    expect(hosts[0].host).toBe('sub.a.tiktok.com')
    expect(hosts[0].lastLabel).toMatch(/httpx/)
  })

  it('returns an empty view when the graph has no hosted work nodes', () => {
    const view = buildClusterView({ nodes: [], edges: [] }, {})
    expect(view.roots).toEqual([])
    expect(view.hostsByRoot.size).toBe(0)
    expect(view.hostCap).toBe(50)
    expect(view.hostToRoot.size).toBe(0)
  })
})
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd dashboard/frontend && npx vitest run src/graph/clusterModel.test.js`
Expected: FAIL — `Cannot find module './clusterModel'`

- [ ] **Step 3: Write the implementation**

```js
// dashboard/frontend/src/graph/clusterModel.js
// Pure: ReactFlow graph (nodes/edges from graph/patch.js) -> tier-1/tier-2
// cluster aggregates for Map. Mirrors flow/clusterModel.js's return shape so
// both views share clusterLayout.js.
import { hostStatus, worseOf, STATUS_RANK } from '../clusterStatus'
import { semanticLabel } from '../components/nodes/NodeCard'

const HOST_CAP = 50
const STRUCTURAL = new Set(['target', 'host'])

const tsKey = (n) => n.ts ?? ''

function emptyView() {
  return { roots: [], hostsByRoot: new Map(), hostCap: HOST_CAP, hostToRoot: new Map() }
}

function hostHierarchy(hosts) {
  const parentOf = (h) => {
    let best = null
    for (const o of hosts) if (o !== h && h.endsWith('.' + o) && (!best || o.length > best.length)) best = o
    return best
  }
  const parent = new Map(hosts.map((h) => [h, parentOf(h)]))
  const children = new Map(hosts.map((h) => [h, []]))
  const roots = []
  for (const h of hosts) {
    const p = parent.get(h)
    if (p && children.has(p)) children.get(p).push(h)
    else roots.push(h)
  }
  return { children, roots }
}

export function buildClusterView(graph, { expandedRoots = new Set() } = {}) {
  const workNodes = (graph?.nodes || []).filter((n) => !STRUCTURAL.has(n.type))
  const sorted = [...workNodes].sort((a, b) => (tsKey(a) > tsKey(b) ? 1 : tsKey(a) < tsKey(b) ? -1 : 0))

  const hostOrder = []
  const seenHost = new Set()
  for (const n of sorted) {
    if (n.host && !seenHost.has(n.host)) { seenHost.add(n.host); hostOrder.push(n.host) }
  }
  if (!hostOrder.length) return emptyView()

  const { roots: rootHosts, children } = hostHierarchy(hostOrder)

  let activeHost = null
  for (let i = sorted.length - 1; i >= 0; i--) {
    if (sorted[i].host) { activeHost = sorted[i].host; break }
  }

  const nodesByHost = new Map(hostOrder.map((h) => [h, []]))
  for (const n of sorted) if (n.host) nodesByHost.get(n.host).push(n)

  const subtreeOf = new Map()
  const collectSubtree = (h) => {
    const list = [h]
    for (const c of children.get(h) || []) list.push(...collectSubtree(c))
    subtreeOf.set(h, list)
    return list
  }
  rootHosts.forEach(collectSubtree)

  const hostToRoot = new Map()
  for (const rootHost of rootHosts) {
    for (const h of subtreeOf.get(rootHost)) hostToRoot.set(h, `root:${rootHost}`)
  }

  const detailOf = (n) => n.data

  const roots = rootHosts.map((host) => {
    const subtree = subtreeOf.get(host)
    let status = 'done', findingsCount = 0, doneCount = 0, runningCount = 0, errCount = 0
    for (const h of subtree) {
      const s = hostStatus(nodesByHost.get(h) || [], h === activeHost, { detail: detailOf })
      status = worseOf(status, s)
      if (s === 'finding_unconfirmed' || s === 'finding_confirmed') findingsCount++
      else if (s === 'err') errCount++
      else if (s === 'running') runningCount++
      else doneCount++
    }
    return { id: `root:${host}`, host, status, hostCount: subtree.length,
      findingsCount, doneCount, runningCount, errCount }
  })

  const hostsByRoot = new Map()
  for (const rootHost of rootHosts) {
    const rootId = `root:${rootHost}`
    if (!expandedRoots.has(rootId)) continue
    const subtree = subtreeOf.get(rootHost).filter((h) => h !== rootHost)
    const entries = subtree.map((host) => {
      const hostNodes = nodesByHost.get(host) || []
      const status = hostStatus(hostNodes, host === activeHost, { detail: detailOf })
      const last = hostNodes[hostNodes.length - 1]
      const lastLabel = last ? semanticLabel(last.type, last.host, last.data || {}) : 'sem eventos'
      return { id: `h:${host}`, host, status, lastLabel }
    })
    entries.sort((a, b) => STATUS_RANK[b.status] - STATUS_RANK[a.status])
    hostsByRoot.set(rootId, entries)
  }

  return { roots, hostsByRoot, hostCap: HOST_CAP, hostToRoot }
}
```

- [ ] **Step 4: Run test to verify it passes**

Run: `cd dashboard/frontend && npx vitest run src/graph/clusterModel.test.js`
Expected: PASS (4 tests)

- [ ] **Step 5: Commit**

```bash
git add dashboard/frontend/src/graph/clusterModel.js dashboard/frontend/src/graph/clusterModel.test.js
git commit -m "feat(dashboard): add graph/clusterModel — tier-1/tier-2 aggregation for Map"
```

---

### Task 5: `clusterLayout.js` — shared ReactFlow layout for tier-1/tier-2

Deletes `graph/layout.js` (dagre-based; only used by the old raw-graph
render Map is dropping) and its test, replacing both `flow/laneLayout.js`
(already deleted in Task 2) and `graph/layout.js` with one shared layout
module, since Task 3 and Task 4's cluster views return identical shapes.

**Files:**
- Create: `dashboard/frontend/src/clusterLayout.js`
- Test: `dashboard/frontend/src/clusterLayout.test.js`
- Delete: `dashboard/frontend/src/graph/layout.js`
- Delete: `dashboard/frontend/src/graph/layout.test.js`

**Interfaces:**
- Consumes: the `{ roots, hostsByRoot, hostCap }` shape from either clusterModel (Tasks 3–4).
- Produces: `layoutClusterView(view, { expandedRoots, colW = 240, rowH = 90 } = {}) -> { nodes: RFNode[], edges: RFEdge[] }`. `RFNode = { id, type: 'card', width, height, position: {x,y}, data }` (data is the root/host card object plus `type: 'root_cluster'|'host_cluster'` and, for roots, `expanded: boolean`). Overflow nodes: `data: { type: 'overflow', host, label }`.

- [ ] **Step 1: Write the failing test**

```js
// dashboard/frontend/src/clusterLayout.test.js
import { describe, it, expect } from 'vitest'
import { layoutClusterView } from './clusterLayout'

const VIEW = {
  hostCap: 2,
  roots: [
    { id: 'root:a.x', host: 'a.x', status: 'done', hostCount: 3, findingsCount: 0, doneCount: 3, runningCount: 0, errCount: 0 },
    { id: 'root:b.x', host: 'b.x', status: 'finding_unconfirmed', hostCount: 1, findingsCount: 1, doneCount: 0, runningCount: 0, errCount: 0 },
  ],
  hostsByRoot: new Map([
    ['root:a.x', [
      { id: 'h:s1.a.x', host: 's1.a.x', status: 'done', lastLabel: 'Triage · 2 ações' },
      { id: 'h:s2.a.x', host: 's2.a.x', status: 'done', lastLabel: 'Triage · 1 ações' },
      { id: 'h:s3.a.x', host: 's3.a.x', status: 'done', lastLabel: 'Triage · 1 ações' },
    ]],
  ]),
}

describe('layoutClusterView', () => {
  it('renders one node per root when nothing is expanded', () => {
    const out = layoutClusterView(VIEW, { expandedRoots: new Set() })
    expect(out.nodes).toHaveLength(2)
    expect(out.edges).toHaveLength(0)
  })

  it('adds host_cluster nodes + fork edges for an expanded root, capped at hostCap', () => {
    const out = layoutClusterView(VIEW, { expandedRoots: new Set(['root:a.x']) })
    const hostNodes = out.nodes.filter((n) => n.data.type === 'host_cluster')
    expect(hostNodes).toHaveLength(2) // capped at hostCap=2, third overflows
  })

  it('adds an overflow card when a root has more hosts than hostCap', () => {
    const out = layoutClusterView(VIEW, { expandedRoots: new Set(['root:a.x']) })
    const overflow = out.nodes.find((n) => n.data.type === 'overflow')
    expect(overflow.data.label).toMatch(/\+1 more/)
    expect(out.edges.filter((e) => e.source === 'root:a.x')).toHaveLength(3) // 2 hosts + overflow
  })

  it('does not add tier-2 nodes/edges for a collapsed root even if hostsByRoot has stale data', () => {
    const out = layoutClusterView(VIEW, { expandedRoots: new Set() })
    expect(out.nodes.every((n) => n.data.type === 'root_cluster')).toBe(true)
    expect(out.edges).toHaveLength(0)
  })
})
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd dashboard/frontend && npx vitest run src/clusterLayout.test.js`
Expected: FAIL — `Cannot find module './clusterLayout'`

- [ ] **Step 3: Write the implementation**

```js
// dashboard/frontend/src/clusterLayout.js
// Pure: cluster view ({roots, hostsByRoot, hostCap}) -> ReactFlow nodes/edges
// for the tier-1/tier-2 canvas. Shared by Flow and Map — both clusterModel.js
// files return the same shape, so one layout serves both.
const W = 220, H = 64

export function layoutClusterView(view, { expandedRoots = new Set(), colW = 240, rowH = 90 } = {}) {
  const { roots = [], hostsByRoot = new Map(), hostCap = 50 } = view || {}
  const nodes = []
  const edges = []
  const EDGE_STYLE = { stroke: '#0ea5e9', strokeDasharray: '4 3' }

  roots.forEach((root, ri) => {
    const y = ri * rowH
    nodes.push(mkNode({ ...root, type: 'root_cluster', expanded: expandedRoots.has(root.id) }, 0, y))
    if (!expandedRoots.has(root.id)) return

    const allHosts = hostsByRoot.get(root.id) || []
    const visible = allHosts.slice(0, hostCap)
    visible.forEach((h, hi) => {
      const x = (hi + 1) * colW
      nodes.push(mkNode({ ...h, type: 'host_cluster' }, x, y))
      edges.push({ id: `${root.id}~>${h.id}`, source: root.id, target: h.id, animated: true, style: EDGE_STYLE })
    })

    if (allHosts.length > hostCap) {
      const overflowId = `${root.id}:more`
      const x = (visible.length + 1) * colW
      nodes.push({
        id: overflowId, type: 'card', width: W, height: H, position: { x, y },
        data: { type: 'overflow', host: root.host, label: `+${allHosts.length - hostCap} more → search` },
      })
      edges.push({ id: `${root.id}~>${overflowId}`, source: root.id, target: overflowId, animated: true, style: EDGE_STYLE })
    }
  })

  return { nodes, edges }
}

function mkNode(card, x, y) {
  return { id: card.id, type: 'card', width: W, height: H, position: { x, y }, data: card }
}
```

Delete the two obsolete files:

```bash
rm dashboard/frontend/src/graph/layout.js dashboard/frontend/src/graph/layout.test.js
```

- [ ] **Step 4: Run test to verify it passes**

Run: `cd dashboard/frontend && npx vitest run src/clusterLayout.test.js`
Expected: PASS (4 tests). `MapView.jsx`/`MapView.test.jsx` still reference
the deleted `graph/layout.js` at this point — fixed in Task 10.

- [ ] **Step 5: Commit**

```bash
git add dashboard/frontend/src/clusterLayout.js dashboard/frontend/src/clusterLayout.test.js
git rm dashboard/frontend/src/graph/layout.js dashboard/frontend/src/graph/layout.test.js
git commit -m "feat(dashboard): add shared clusterLayout.js, remove dagre-based graph/layout.js"
```

---

### Task 6: `NodeCard.jsx` — root_cluster/host_cluster/overflow render branches

**Files:**
- Modify: `dashboard/frontend/src/components/nodes/NodeCard.jsx` (replace entire contents)
- Modify: `dashboard/frontend/src/components/nodes/NodeCard.test.jsx` (append new tests to existing file)

**Interfaces:**
- Consumes: node `data` prop shaped `{ type: 'root_cluster'|'host_cluster'|'overflow', host, status, hostCount?, findingsCount?, doneCount?, runningCount?, errCount?, lastLabel?, expanded?, pulse?, label? }` (from `clusterLayout.js`, Task 5) — alongside the existing raw-event shape it already handles.
- Produces: unchanged `NODE_STYLE`, `semanticLabel` exports (existing consumers — `graph/clusterModel.js` Task 4 — keep working) plus the new render branches.

- [ ] **Step 1: Write the failing test**

Append to the existing `dashboard/frontend/src/components/nodes/NodeCard.test.jsx` (keep all 7 existing `it(...)` blocks as-is, add these inside the same `describe`):

```jsx
  it('renders a root_cluster card with host count badge and aggregate stats', () => {
    wrap(<NodeCard data={{ type: 'root_cluster', host: 'tiktok.com', status: 'finding_unconfirmed',
      hostCount: 42, findingsCount: 3, doneCount: 38, runningCount: 0, errCount: 1 }} />)
    expect(screen.getByText('tiktok.com')).toBeInTheDocument()
    expect(screen.getByText('[42]')).toBeInTheDocument()
    expect(screen.getByText(/3 findings/)).toBeInTheDocument()
  })

  it('pulses a root_cluster dot for finding_unconfirmed status', () => {
    wrap(<NodeCard data={{ type: 'root_cluster', host: 'a.x', status: 'finding_unconfirmed', hostCount: 1 }} />)
    expect(screen.getByTestId('node-dot').className).toMatch(/animate-pulse/)
  })

  it('does not pulse a host_cluster dot for done status', () => {
    wrap(<NodeCard data={{ type: 'host_cluster', host: 'a.x', status: 'done', lastLabel: 'Triage · 1 ações' }} />)
    expect(screen.getByTestId('node-dot').className).not.toMatch(/animate-pulse/)
  })

  it('rings a search-pulsed cluster card amber regardless of status', () => {
    const { container } = wrap(<NodeCard data={{ type: 'host_cluster', host: 'a.x', status: 'done', lastLabel: '', pulse: true }} />)
    expect(container.querySelector('.rounded-md').className).toMatch(/border-amber-400/)
  })

  it('renders an overflow card label', () => {
    wrap(<NodeCard data={{ type: 'overflow', host: 'a.x', label: '+5 more → search' }} />)
    expect(screen.getByText('+5 more → search')).toBeInTheDocument()
  })
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd dashboard/frontend && npx vitest run src/components/nodes/NodeCard.test.jsx`
Expected: FAIL — root_cluster/host_cluster/overflow text not found (current `NodeCard` falls through to `NODE_STYLE.decision` + `semanticLabel`, which don't understand these types)

- [ ] **Step 3: Write the implementation**

```jsx
// dashboard/frontend/src/components/nodes/NodeCard.jsx (replaces entire file)
import { Handle, Position } from 'reactflow'

export const NODE_STYLE = {
  target:    { ring: 'border-fuchsia-500', dot: 'bg-fuchsia-400' },
  host:      { ring: 'border-cyan-500',    dot: 'bg-cyan-400' },
  reasoning: { ring: 'border-violet-500',  dot: 'bg-violet-400' },
  tool_run:  { ring: 'border-sky-500',     dot: 'bg-sky-400' },
  tool_call: { ring: 'border-sky-800',     dot: 'bg-sky-700' },
  llm_call:  { ring: 'border-violet-700',  dot: 'bg-violet-600' },
  consult:   { ring: 'border-amber-500',   dot: 'bg-amber-400' },
  finding:   { ring: 'border-emerald-500', dot: 'bg-emerald-400' },
  decision:  { ring: 'border-slate-500',   dot: 'bg-slate-400' },
  triage_batch: { ring: 'border-amber-600', dot: 'bg-amber-500' },
  root_cluster: { ring: 'border-cyan-500', dot: 'bg-cyan-400' },
  host_cluster: { ring: 'border-cyan-700', dot: 'bg-cyan-500' },
  overflow:  { ring: 'border-slate-700',   dot: 'bg-slate-600' },
}

const STATUS_DOT = {
  finding_unconfirmed: 'bg-emerald-400 animate-pulse',
  finding_confirmed: 'bg-emerald-400',
  err: 'bg-rose-400',
  running: 'bg-cyan-400 animate-pulse',
  done: 'bg-slate-500',
}
const STATUS_RING = {
  finding_unconfirmed: 'border-emerald-500',
  finding_confirmed: 'border-emerald-500',
  err: 'border-rose-500',
  running: 'border-cyan-500',
  done: 'border-slate-600',
}

// Human-readable title per event type. Keep in sync with FlowView tooltips.
export function semanticLabel(type, host, d = {}) {
  switch (type) {
    case 'host':
    case 'target': return host || d.label || ''
    case 'tool_run': return `${d.tool || 'tool'} → exit ${d.exit}`
    case 'tool_call': return `${d.tool || d.name || 'tool call'}`
    case 'llm_call': return `LLM ${d.model || d.phase || 'call'}`
    case 'triage_batch': return `Group triage (${(d.batch_hosts || []).length} hosts)`
    case 'reasoning': return d.summary || 'reasoning'
    case 'decision': return `decision: ${d.summary || d.choice || ''}`.trim()
    case 'consult': return `consult: ${d.reason || ''}`.trim()
    case 'finding': return `${d.vuln_class || 'finding'} ${d.confirmed ? '✓' : '?'}`
    case 'loop_detected': return 'loop detected'
    case 'limit_hit': return 'token limit'
    case 'directive_consumed': return 'directive'
    default: return type
  }
}

function ClusterCard({ card, pulse }) {
  const { type, host, status, hostCount, findingsCount, doneCount, runningCount, errCount, lastLabel, expanded } = card
  const ring = pulse
    ? 'border-amber-400 shadow-[0_0_0_2px_rgba(251,191,36,0.6)]'
    : (STATUS_RING[status] || STATUS_RING.done)
  const dot = STATUS_DOT[status] || STATUS_DOT.done
  const stats = type === 'root_cluster'
    ? [findingsCount ? `${findingsCount} findings` : null,
       doneCount ? `${doneCount} done` : null,
       runningCount ? `${runningCount} running` : null,
       errCount ? `${errCount} err` : null].filter(Boolean).join('  ')
    : lastLabel
  return (
    <div className={`rounded-md border ${ring} bg-slate-900/90 px-3 py-2 text-xs max-w-[220px]`}>
      <Handle type="target" position={Position.Top} className="!bg-slate-600" />
      <div className="flex items-center gap-2 font-medium text-slate-200">
        <span data-testid="node-dot" className={`h-2 w-2 rounded-full ${dot}`} />
        {type === 'root_cluster' && <span>{expanded ? '▾' : '▸'}</span>}
        <span>{host}</span>
        {type === 'root_cluster' && <span className="text-slate-500">[{hostCount}]</span>}
      </div>
      {stats && <div className="mt-0.5 text-[10px] text-slate-500">{stats}</div>}
      <Handle type="source" position={Position.Bottom} className="!bg-slate-600" />
    </div>
  )
}

export default function NodeCard({ data }) {
  const { type, host, active, pulse, data: d = {} } = data

  if (type === 'root_cluster' || type === 'host_cluster') {
    return <ClusterCard card={data} pulse={pulse} />
  }
  if (type === 'overflow') {
    return (
      <div className="rounded-md border border-dashed border-slate-700 bg-slate-900/60 px-3 py-2 text-xs text-slate-500 max-w-[220px]">
        <Handle type="target" position={Position.Top} className="!bg-slate-600" />
        {data.label}
      </div>
    )
  }

  const style = NODE_STYLE[type] || NODE_STYLE.decision
  const title = data.label || semanticLabel(type, host, d)
  const ring = active ? 'border-cyan-300 shadow-[0_0_0_2px_rgba(34,211,238,0.5)]' : style.ring
  const dot = active ? `${style.dot} animate-pulse` : style.dot
  const isStructural = type === 'host' || type === 'target'
  return (
    <div className={`rounded-md border ${ring} bg-slate-900/90 px-3 py-2 text-xs max-w-[220px]`}>
      <Handle type="target" position={Position.Top} className="!bg-slate-600" />
      <div className="flex items-center gap-2 font-medium text-slate-200">
        <span data-testid="node-dot" className={`h-2 w-2 rounded-full ${dot}`} />
        {title}
      </div>
      {!isStructural && <div className="mt-0.5 text-[10px] uppercase tracking-wide text-slate-500">{type}</div>}
      <Handle type="source" position={Position.Bottom} className="!bg-slate-600" />
    </div>
  )
}
```

- [ ] **Step 4: Run test to verify it passes**

Run: `cd dashboard/frontend && npx vitest run src/components/nodes/NodeCard.test.jsx`
Expected: PASS (12 tests — 7 existing + 5 new)

- [ ] **Step 5: Commit**

```bash
git add dashboard/frontend/src/components/nodes/NodeCard.jsx dashboard/frontend/src/components/nodes/NodeCard.test.jsx
git commit -m "feat(dashboard): add root_cluster/host_cluster/overflow card variants to NodeCard"
```

---

### Task 7: `SearchBar.jsx` — host search shared by Flow and Map

**Files:**
- Create: `dashboard/frontend/src/components/SearchBar.jsx`
- Test: `dashboard/frontend/src/components/SearchBar.test.jsx`

**Interfaces:**
- Produces: `<SearchBar onSearch={(query: string) => void} />` — calls `onSearch` with the raw input value on submit (Enter or button click).

- [ ] **Step 1: Write the failing test**

```jsx
// dashboard/frontend/src/components/SearchBar.test.jsx
import { render, screen, fireEvent } from '@testing-library/react'
import { describe, it, expect, vi } from 'vitest'
import SearchBar from './SearchBar'

describe('SearchBar', () => {
  it('calls onSearch with the typed query on submit', () => {
    const onSearch = vi.fn()
    render(<SearchBar onSearch={onSearch} />)
    fireEvent.change(screen.getByPlaceholderText(/buscar host/i), { target: { value: 'api.x' } })
    fireEvent.click(screen.getByRole('button', { name: /buscar/i }))
    expect(onSearch).toHaveBeenCalledWith('api.x')
  })

  it('does not call onSearch on mount', () => {
    const onSearch = vi.fn()
    render(<SearchBar onSearch={onSearch} />)
    expect(onSearch).not.toHaveBeenCalled()
  })
})
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd dashboard/frontend && npx vitest run src/components/SearchBar.test.jsx`
Expected: FAIL — `Cannot find module './SearchBar'`

- [ ] **Step 3: Write the implementation**

```jsx
// dashboard/frontend/src/components/SearchBar.jsx
import { useState } from 'react'

export default function SearchBar({ onSearch }) {
  const [value, setValue] = useState('')
  const submit = (e) => { e.preventDefault(); onSearch(value) }
  return (
    <form onSubmit={submit} className="flex items-center gap-1">
      <input value={value} onChange={(e) => setValue(e.target.value)} placeholder="buscar host…"
             className="text-xs px-2 py-1 rounded bg-slate-800 text-slate-200 placeholder-slate-500 border border-slate-700 w-48" />
      <button type="submit" className="text-xs px-2 py-1 bg-slate-800 rounded text-slate-300">buscar</button>
    </form>
  )
}
```

- [ ] **Step 4: Run test to verify it passes**

Run: `cd dashboard/frontend && npx vitest run src/components/SearchBar.test.jsx`
Expected: PASS (2 tests)

- [ ] **Step 5: Commit**

```bash
git add dashboard/frontend/src/components/SearchBar.jsx dashboard/frontend/src/components/SearchBar.test.jsx
git commit -m "feat(dashboard): add SearchBar for host search in Flow/Map"
```

---

### Task 8: `DetailPanel.jsx` — `host_timeline` branch for the tier-3 panel

**Files:**
- Modify: `dashboard/frontend/src/components/DetailPanel.jsx`
- Modify: `dashboard/frontend/src/components/DetailPanel.test.jsx` (append new tests)

**Interfaces:**
- Consumes: `explain` from `../explain` (existing, unchanged).
- Produces: `<DetailPanel selected={...} apex noiseToggle={{value, onChange}}? ... />`. New: when `selected.type === 'host_timeline'`, `selected = { type: 'host_timeline', host, id, cards: Card[] }` where each `Card` is anything `explain()` accepts (`{id, type, host, phase, detail, subEvents}`). Existing single-node `selected` shape (`{type, host, id, data|detail, ...}` + optional `neighbors`) is unchanged — this is a new branch, not a rewrite.

- [ ] **Step 1: Write the failing test**

Append to `dashboard/frontend/src/components/DetailPanel.test.jsx` (keep the 4 existing tests, add inside the same `describe`):

```jsx
  it('renders a host_timeline as a stacked narrative, one block per card', () => {
    render(<DetailPanel apex="x" onClose={() => {}}
      selected={{ type: 'host_timeline', host: 'sub.api.x', id: 'h:sub.api.x', cards: [
        { id: 'h:sub.api.x', type: 'host', host: 'sub.api.x' },
        { id: 'p1', type: 'phase', host: 'sub.api.x', phase: 'hunt', label: 'Hunt · 2 ações',
          detail: {}, subEvents: [
            { type: 'tool_run', detail: { tool: 'nuclei', exit: 0 } },
            { type: 'reasoning', detail: { summary: 'reaches metadata' } },
          ] },
      ] }} />)
    expect(screen.getByText('sub.api.x')).toBeInTheDocument()
    expect(screen.getByText(/nuclei/)).toBeInTheDocument()
    expect(screen.getByText(/reaches metadata/)).toBeInTheDocument()
  })

  it('shows a placeholder when a host_timeline has no cards beyond the host itself', () => {
    render(<DetailPanel apex="x" onClose={() => {}}
      selected={{ type: 'host_timeline', host: 'ghost.x', id: 'h:ghost.x', cards: [
        { id: 'h:ghost.x', type: 'host', host: 'ghost.x' },
      ] }} />)
    expect(screen.getByText(/sem eventos/i)).toBeInTheDocument()
  })

  it('renders a noise toggle checkbox when noiseToggle is passed', () => {
    render(<DetailPanel apex="x" onClose={() => {}}
      noiseToggle={{ value: false, onChange: () => {} }}
      selected={{ type: 'host_timeline', host: 'a.x', id: 'h:a.x', cards: [{ id: 'h:a.x', type: 'host', host: 'a.x' }] }} />)
    expect(screen.getByRole('checkbox')).toBeInTheDocument()
  })
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd dashboard/frontend && npx vitest run src/components/DetailPanel.test.jsx`
Expected: FAIL — current `DetailPanel` treats `selected.type === 'host_timeline'` as an unknown single node and calls `explain()` on the whole `selected` object, producing none of the expected text

- [ ] **Step 3: Write the implementation**

```jsx
// dashboard/frontend/src/components/DetailPanel.jsx (replaces entire file)
import SteerForm from './SteerForm'
import { postDirective } from '../api'
import { explain } from '../explain'

export default function DetailPanel({ selected, apex, onClose, neighbors, subEvents, noiseToggle }) {
  if (!selected) return null

  if (selected.type === 'host_timeline') {
    const cards = (selected.cards || []).filter((c) => c.type !== 'host')
    return (
      <aside className="absolute top-0 right-0 h-full w-80 bg-slate-900/95 border-l border-slate-800 p-4 overflow-auto text-sm">
        <button onClick={onClose} className="text-cyan-400 text-xs mb-2">close ✕</button>
        <h3 className="font-semibold text-slate-200">{selected.host}</h3>
        {noiseToggle && (
          <label className="mt-1 flex items-center gap-1 text-[11px] text-slate-500">
            <input type="checkbox" checked={noiseToggle.value} onChange={(e) => noiseToggle.onChange(e.target.checked)} />
            show llm_call / tool_call
          </label>
        )}
        <div className="mt-2 space-y-3">
          {cards.length === 0 && <p className="text-slate-500 text-xs">sem eventos</p>}
          {cards.map((c) => {
            const { headline, lines, quotes, outcome } = explain(c, {})
            return (
              <div key={c.id} className="border-l-2 border-slate-700 pl-2">
                <div className="text-slate-200 text-xs font-medium">{headline || c.type}</div>
                {outcome && <div className="text-emerald-300 text-xs">{outcome}</div>}
                {lines.map((l, i) => <div key={i} className="text-slate-400 text-[11px]">{l}</div>)}
                {quotes.map((q, i) => <blockquote key={i} className="text-slate-300 text-[11px] italic">"{q}"</blockquote>)}
              </div>
            )
          })}
        </div>
        <SteerForm apex={apex} seedHost={selected.host} sourceNode={selected.id} onSubmit={postDirective} />
      </aside>
    )
  }

  const { type, host, id } = selected
  const detail = selected.detail ?? selected.data ?? {}
  const node = { type, host, phase: selected.phase, label: selected.label, detail, subEvents: selected.subEvents }
  const { headline, lines, quotes, outcome } = explain(node, { neighbors, subEvents })

  return (
    <aside className="absolute top-0 right-0 h-full w-80 bg-slate-900/95 border-l border-slate-800 p-4 overflow-auto text-sm">
      <button onClick={onClose} className="text-cyan-400 text-xs mb-2">close ✕</button>
      <h3 className="font-semibold text-slate-200">{headline || type}</h3>
      {host && !headline.includes(host) && <p className="text-slate-400 text-xs">{host}</p>}

      {outcome && <p className="mt-2 text-emerald-300">{outcome}</p>}

      {lines.length > 0 && (
        <ul className="mt-2 space-y-1 text-slate-200 text-xs list-none">
          {lines.map((l, i) => <li key={i}>{l}</li>)}
        </ul>
      )}

      {quotes.length > 0 && (
        <div className="mt-3 space-y-1">
          {quotes.map((q, i) => (
            <blockquote key={i} className="border-l-2 border-slate-600 pl-2 text-slate-300 text-xs italic">"{q}"</blockquote>
          ))}
        </div>
      )}

      <details className="mt-3">
        <summary className="text-slate-500 text-xs cursor-pointer">raw</summary>
        <pre className="whitespace-pre-wrap text-slate-400 text-[11px] mt-1">{JSON.stringify(detail, null, 2)}</pre>
      </details>

      {host && <SteerForm apex={apex} seedHost={host} sourceNode={id} onSubmit={postDirective} />}
    </aside>
  )
}
```

- [ ] **Step 4: Run test to verify it passes**

Run: `cd dashboard/frontend && npx vitest run src/components/DetailPanel.test.jsx`
Expected: PASS (7 tests — 4 existing + 3 new)

- [ ] **Step 5: Commit**

```bash
git add dashboard/frontend/src/components/DetailPanel.jsx dashboard/frontend/src/components/DetailPanel.test.jsx
git commit -m "feat(dashboard): add host_timeline branch to DetailPanel for the tier-3 panel"
```

---

### Task 9: Rewire `FlowView.jsx`

**Files:**
- Modify: `dashboard/frontend/src/components/FlowView.jsx` (replace entire contents)
- Modify: `dashboard/frontend/src/components/FlowView.test.jsx` (replace entire contents)

**Interfaces:**
- Consumes: `buildClusterView` from `../flow/clusterModel` (Task 3), `layoutClusterView` from `../clusterLayout` (Task 5), `buildHostTimeline` from `../flow/storyline` (Task 2), `NodeCard` (Task 6), `DetailPanel` (Task 8), `SearchBar` (Task 7).
- Produces: `<FlowView apex events />` — unchanged public props (no changes needed in `screens/TargetDetail.jsx`, which already passes `apex`/`events`).

- [ ] **Step 1: Write the failing test**

```jsx
// dashboard/frontend/src/components/FlowView.test.jsx (replaces entire file)
import { render, screen, fireEvent } from '@testing-library/react'
import { describe, it, expect, vi } from 'vitest'

vi.mock('reactflow', () => ({
  __esModule: true,
  default: ({ nodes, onNodeClick }) => (
    <div data-testid="rf">
      {nodes.map((n) => (
        <button key={n.id} data-testid="card" onClick={() => onNodeClick({}, n)}>
          {n.data.host || n.data.label}
        </button>
      ))}
    </div>
  ),
  Background: () => null, Controls: () => null, MiniMap: () => null,
}))

import FlowView from './FlowView'

const T = (s) => `2026-07-02T00:00:${String(s).padStart(2, '0')}Z`
const EV = [
  { id: 'e1', ts: T(1), host: 'api.x', phase: 'recon', type: 'tool_run', detail: { tool: 'subfinder' } },
  { id: 'e2', ts: T(2), host: 'sub.api.x', phase: 'hunt', type: 'tool_run', detail: { tool: 'nuclei', exit: 0 } },
  { id: 'e3', ts: T(3), host: 'sub.api.x', phase: 'hunt', type: 'reasoning', detail: { summary: 'reaches metadata' } },
]

describe('FlowView', () => {
  it('renders only root cards by default — subdomains stay collapsed', () => {
    render(<FlowView apex="x" events={EV} />)
    expect(screen.getAllByTestId('card')).toHaveLength(1) // just the api.x root
    expect(screen.getByText('api.x')).toBeInTheDocument()
  })

  it('expands a root on click to reveal its host_cluster cards', () => {
    render(<FlowView apex="x" events={EV} />)
    fireEvent.click(screen.getByText('api.x'))
    expect(screen.getAllByTestId('card')).toHaveLength(2) // root + sub.api.x
    expect(screen.getByText('sub.api.x')).toBeInTheDocument()
  })

  it('opens the host timeline panel on a host_cluster click without collapsing the root', () => {
    render(<FlowView apex="x" events={EV} />)
    fireEvent.click(screen.getByText('api.x'))
    fireEvent.click(screen.getByText('sub.api.x'))
    expect(screen.getAllByTestId('card')).toHaveLength(2) // still expanded
    expect(screen.getByText(/reaches metadata/)).toBeInTheDocument() // panel narrative
  })

  it("search jumps to a matching host: expands its root and opens the panel", () => {
    render(<FlowView apex="x" events={EV} />)
    fireEvent.change(screen.getByPlaceholderText(/buscar host/i), { target: { value: 'sub.api' } })
    fireEvent.click(screen.getByRole('button', { name: /buscar/i }))
    expect(screen.getAllByTestId('card')).toHaveLength(2)
    expect(screen.getByText(/reaches metadata/)).toBeInTheDocument()
  })

  it('shows the empty state when no events', () => {
    render(<FlowView apex="x" events={[]} />)
    expect(screen.getByText(/waiting for activity/i)).toBeInTheDocument()
  })
})
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd dashboard/frontend && npx vitest run src/components/FlowView.test.jsx`
Expected: FAIL — old `FlowView.jsx` still imports the deleted `buildStoryline`/`layoutStoryline` (module resolution error) and renders milestone cards, not cluster cards

- [ ] **Step 3: Write the implementation**

```jsx
// dashboard/frontend/src/components/FlowView.jsx (replaces entire file)
import { useMemo, useState } from 'react'
import ReactFlow, { Background, Controls, MiniMap } from 'reactflow'
import 'reactflow/dist/style.css'
import { buildClusterView } from '../flow/clusterModel'
import { layoutClusterView } from '../clusterLayout'
import { buildHostTimeline } from '../flow/storyline'
import NodeCard from './nodes/NodeCard'
import DetailPanel from './DetailPanel'
import SearchBar from './SearchBar'

const nodeTypes = { card: NodeCard }

export default function FlowView({ apex, events }) {
  const [expandedRoots, setExpandedRoots] = useState(() => new Set())
  const [selectedHost, setSelectedHost] = useState(null)
  const [pulseId, setPulseId] = useState(null)

  const cluster = useMemo(() => buildClusterView(events, { expandedRoots }), [events, expandedRoots])
  const view = useMemo(() => {
    const laid = layoutClusterView(cluster, { expandedRoots })
    return {
      ...laid,
      nodes: laid.nodes.map((n) => (n.id === pulseId ? { ...n, data: { ...n.data, pulse: true } } : n)),
    }
  }, [cluster, expandedRoots, pulseId])

  const timeline = useMemo(() => (selectedHost ? buildHostTimeline(events, selectedHost) : null), [events, selectedHost])

  const toggleRoot = (id) => setExpandedRoots((prev) => {
    const next = new Set(prev)
    next.has(id) ? next.delete(id) : next.add(id)
    return next
  })

  const handleNodeClick = (_, n) => {
    const { type, host } = n.data
    if (type === 'root_cluster') { toggleRoot(n.id); return }
    if (type === 'overflow') return
    setSelectedHost(host)
  }

  const handleSearch = (query) => {
    const q = query.trim().toLowerCase()
    if (!q) return
    const host = Array.from(cluster.hostToRoot.keys()).find((h) => h.toLowerCase().includes(q))
    if (!host) return
    const rootId = cluster.hostToRoot.get(host)
    setExpandedRoots((prev) => new Set(prev).add(rootId))
    setSelectedHost(host)
    setPulseId(rootId === `root:${host}` ? rootId : `h:${host}`)
    setTimeout(() => setPulseId(null), 1500)
  }

  if (!cluster.roots.length) {
    return <div className="h-[70vh] w-full border border-slate-800 rounded-lg flex items-center justify-center text-slate-500">waiting for activity…</div>
  }

  return (
    <div className="h-[70vh] w-full border border-slate-800 rounded-lg relative">
      <div className="absolute z-10 top-2 left-2 right-2">
        <SearchBar onSearch={handleSearch} />
      </div>
      <ReactFlow nodes={view.nodes} edges={view.edges} nodeTypes={nodeTypes}
                 onNodeClick={handleNodeClick} fitView minZoom={0.1} onlyRenderVisibleElements>
        <Background color="#1e293b" gap={20} />
        <MiniMap pannable zoomable className="!bg-slate-900" />
        <Controls />
      </ReactFlow>
      <DetailPanel
        selected={selectedHost ? { type: 'host_timeline', host: selectedHost, id: `h:${selectedHost}`, cards: timeline?.cards || [] } : null}
        apex={apex}
        onClose={() => setSelectedHost(null)}
      />
    </div>
  )
}
```

- [ ] **Step 4: Run test to verify it passes**

Run: `cd dashboard/frontend && npx vitest run src/components/FlowView.test.jsx`
Expected: PASS (5 tests)

- [ ] **Step 5: Commit**

```bash
git add dashboard/frontend/src/components/FlowView.jsx dashboard/frontend/src/components/FlowView.test.jsx
git commit -m "feat(dashboard): rewire FlowView to the 3-tier cluster canvas"
```

---

### Task 10: Rewire `MapView.jsx`

**Files:**
- Modify: `dashboard/frontend/src/components/MapView.jsx` (replace entire contents)
- Modify: `dashboard/frontend/src/components/MapView.test.jsx` (replace entire contents)

**Interfaces:**
- Consumes: `buildClusterView` from `../graph/clusterModel` (Task 4), `layoutClusterView` from `../clusterLayout` (Task 5), `NodeCard` (Task 6), `DetailPanel` (Task 8), `SearchBar` (Task 7), `MapStatusBar` (unchanged), `applyEvent`/`filterInfraNodes`/`RUNTIME0`/`reduceRuntime` from `../graph/patch` (unchanged).
- Produces: `<MapView apex />` — unchanged public props (no changes needed in `screens/TargetDetail.jsx`). The old DAG/Force layout toggle and per-type hide chips (`llm_call`, `tool_call`, ...) are removed from the canvas — noise filtering now happens only inside the tier-3 panel via a single `showNoise` toggle.

- [ ] **Step 1: Write the failing test**

```jsx
// dashboard/frontend/src/components/MapView.test.jsx (replaces entire file)
import { render, screen, fireEvent, waitFor } from '@testing-library/react'
import { describe, it, expect, vi, beforeEach } from 'vitest'

vi.mock('reactflow', () => ({
  __esModule: true,
  default: ({ nodes, onNodeClick }) => (
    <div data-testid="rf">
      {nodes.map((n) => (
        <button key={n.id} data-testid="card" onClick={() => onNodeClick({}, n)}>
          {n.data.host || n.data.label}
        </button>
      ))}
    </div>
  ),
  Background: () => null, Controls: () => null, MiniMap: () => null,
}))

vi.mock('../api', () => ({
  fetchGraph: vi.fn().mockResolvedValue({
    nodes: [
      { id: 'host:a.x', type: 'host', host: 'a.x' },
      { id: 'e1', type: 'tool_run', host: 'a.x', ts: '2026-07-02T00:00:01Z', data: { tool: 'nuclei', exit: 0 } },
      { id: 'host:sub.a.x', type: 'host', host: 'sub.a.x' },
      { id: 'e2', type: 'tool_run', host: 'sub.a.x', ts: '2026-07-02T00:00:02Z', data: { tool: 'httpx', exit: 0 } },
    ],
    edges: [],
  }),
  fetchTarget: vi.fn().mockResolvedValue({ status: 'running', phase: 'hunt' }),
  openEventStream: vi.fn(() => ({ close() {} })),
  postDirective: vi.fn(),
}))

import MapView from './MapView'

describe('MapView', () => {
  beforeEach(() => vi.clearAllMocks())

  it('renders only root cards by default', async () => {
    render(<MapView apex="x" />)
    await waitFor(() => expect(screen.getAllByTestId('card')).toHaveLength(1))
    expect(screen.getByText('a.x')).toBeInTheDocument()
  })

  it('expands a root to reveal its subdomain host_cluster card', async () => {
    render(<MapView apex="x" />)
    await waitFor(() => expect(screen.getAllByTestId('card')).toHaveLength(1))
    fireEvent.click(screen.getByText('a.x'))
    await waitFor(() => expect(screen.getAllByTestId('card')).toHaveLength(2))
    expect(screen.getByText('sub.a.x')).toBeInTheDocument()
  })

  it('clicking a host_cluster card opens the host timeline panel', async () => {
    render(<MapView apex="x" />)
    await waitFor(() => expect(screen.getAllByTestId('card')).toHaveLength(1))
    fireEvent.click(screen.getByText('a.x'))
    await waitFor(() => screen.getByText('sub.a.x'))
    fireEvent.click(screen.getByText('sub.a.x'))
    expect(await screen.findByText(/httpx/)).toBeInTheDocument()
  })

  it('search jumps to a matching host and opens its panel', async () => {
    render(<MapView apex="x" />)
    await waitFor(() => expect(screen.getAllByTestId('card')).toHaveLength(1))
    fireEvent.change(screen.getByPlaceholderText(/buscar host/i), { target: { value: 'sub.a' } })
    fireEvent.click(screen.getByRole('button', { name: /buscar/i }))
    expect(await screen.findByText(/httpx/)).toBeInTheDocument()
  })
})
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd dashboard/frontend && npx vitest run src/components/MapView.test.jsx`
Expected: FAIL — old `MapView.jsx` imports the deleted `graph/layout.js` (module resolution error) and renders per-event nodes, not cluster cards

- [ ] **Step 3: Write the implementation**

```jsx
// dashboard/frontend/src/components/MapView.jsx (replaces entire file)
import { useEffect, useMemo, useState } from 'react'
import ReactFlow, { Background, Controls, MiniMap } from 'reactflow'
import 'reactflow/dist/style.css'
import { fetchGraph, fetchTarget, openEventStream } from '../api'
import { applyEvent, filterInfraNodes, RUNTIME0, reduceRuntime } from '../graph/patch'
import { buildClusterView } from '../graph/clusterModel'
import { layoutClusterView } from '../clusterLayout'
import NodeCard from './nodes/NodeCard'
import MapStatusBar from './MapStatusBar'
import DetailPanel from './DetailPanel'
import SearchBar from './SearchBar'

const nodeTypes = { card: NodeCard }
const NOISE_TYPES = new Set(['llm_call', 'tool_call'])

export default function MapView({ apex }) {
  const [graph, setGraph] = useState({ nodes: [], edges: [] })
  const [runtime, setRuntime] = useState(RUNTIME0)
  const [expandedRoots, setExpandedRoots] = useState(() => new Set())
  const [selectedHost, setSelectedHost] = useState(null)
  const [pulseId, setPulseId] = useState(null)
  const [showNoise, setShowNoise] = useState(false)

  useEffect(() => {
    setRuntime(RUNTIME0)
    fetchGraph(apex).then((g) => setGraph(filterInfraNodes(g)))
    fetchTarget(apex).then((t) =>
      setRuntime((r) => ({ ...r, status: t.status || r.status, phase: t.phase || r.phase }))
    ).catch(() => {})
    const ws = openEventStream(apex, (ev) => {
      setGraph((g) => applyEvent(g, ev, apex))
      setRuntime((r) => reduceRuntime(r, ev))
    })
    return () => ws.close()
  }, [apex])

  const cluster = useMemo(() => buildClusterView(graph, { expandedRoots }), [graph, expandedRoots])
  const view = useMemo(() => {
    const laid = layoutClusterView(cluster, { expandedRoots })
    return {
      ...laid,
      nodes: laid.nodes.map((n) => (n.id === pulseId ? { ...n, data: { ...n.data, pulse: true } } : n)),
    }
  }, [cluster, expandedRoots, pulseId])

  const hostCards = useMemo(() => {
    if (!selectedHost) return null
    return graph.nodes
      .filter((n) => n.host === selectedHost && n.type !== 'host' && n.type !== 'target')
      .filter((n) => showNoise || !NOISE_TYPES.has(n.type))
      .sort((a, b) => ((a.ts ?? '') > (b.ts ?? '') ? 1 : (a.ts ?? '') < (b.ts ?? '') ? -1 : 0))
      .map((n) => ({ id: n.id, type: n.type, host: n.host, phase: n.phase, detail: n.data, subEvents: [] }))
  }, [graph, selectedHost, showNoise])

  const toggleRoot = (id) => setExpandedRoots((prev) => {
    const next = new Set(prev)
    next.has(id) ? next.delete(id) : next.add(id)
    return next
  })

  const handleNodeClick = (_, n) => {
    const { type, host } = n.data
    if (type === 'root_cluster') { toggleRoot(n.id); return }
    if (type === 'overflow') return
    setSelectedHost(host)
  }

  const handleSearch = (query) => {
    const q = query.trim().toLowerCase()
    if (!q) return
    const host = Array.from(cluster.hostToRoot.keys()).find((h) => h.toLowerCase().includes(q))
    if (!host) return
    const rootId = cluster.hostToRoot.get(host)
    setExpandedRoots((prev) => new Set(prev).add(rootId))
    setSelectedHost(host)
    setPulseId(rootId === `root:${host}` ? rootId : `h:${host}`)
    setTimeout(() => setPulseId(null), 1500)
  }

  return (
    <div className="h-[70vh] w-full border border-slate-800 rounded-lg relative">
      <div className="absolute z-10 top-2 left-2 right-2 flex flex-wrap gap-2 items-center">
        <MapStatusBar runtime={runtime} />
        <span className="flex-1" />
        <SearchBar onSearch={handleSearch} />
      </div>
      <ReactFlow nodes={view.nodes} edges={view.edges} nodeTypes={nodeTypes}
                 onNodeClick={handleNodeClick} fitView minZoom={0.1} onlyRenderVisibleElements>
        <Background color="#1e293b" gap={20} />
        <MiniMap pannable zoomable className="!bg-slate-900" />
        <Controls />
      </ReactFlow>
      <DetailPanel
        selected={selectedHost ? { type: 'host_timeline', host: selectedHost, id: `host:${selectedHost}`, cards: hostCards || [] } : null}
        apex={apex}
        onClose={() => setSelectedHost(null)}
        noiseToggle={{ value: showNoise, onChange: setShowNoise }}
      />
    </div>
  )
}
```

- [ ] **Step 4: Run test to verify it passes**

Run: `cd dashboard/frontend && npx vitest run src/components/MapView.test.jsx`
Expected: PASS (4 tests)

- [ ] **Step 5: Commit**

```bash
git add dashboard/frontend/src/components/MapView.jsx dashboard/frontend/src/components/MapView.test.jsx
git commit -m "feat(dashboard): rewire MapView to the 3-tier cluster canvas"
```

---

### Task 11: Full suite + manual smoke test against tiktok.com

**Files:** none (verification only).

- [ ] **Step 1: Run the full frontend suite**

Run: `cd dashboard/frontend && npx vitest run`
Expected: PASS, 0 failures. This catches any stale reference to the deleted
`flow/laneLayout.js` / `graph/layout.js` / `buildStoryline` left in other
files (e.g. `screens/TargetDetail.jsx` — expected to have none, since it only
imports `FlowView`/`MapView` by their unchanged public props).

- [ ] **Step 2: Manual smoke test against the real tiktok.com run**

The dashboard backend serves `targets/tiktok.com/events.jsonl` (11,736
events / 697 hosts) — this is the exact data that crashed before this plan.

```bash
cd dashboard/backend && python3 -m uvicorn main:app --reload &
cd dashboard/frontend && npm run dev
```

Open the dashboard, navigate to the tiktok.com target, and check:
- **Flow tab**: loads without freezing; shows ~12 root cards, no wall of
  cards or overlapping blue edges.
- Click a root card: expands to show its subdomain host-cards (≤50), root
  card chevron flips to `▾`.
- Click a host-card: side panel opens on the right showing that host's
  timeline (recon/fingerprint/triage/hunt phase cards).
- Type a subdomain hostname into the search box, click "buscar": its root
  auto-expands, the panel opens on that host, and the matched card has a
  brief amber pulse.
- **Map tab**: same checks (root cards, expand, host panel, search) —
  additionally verify the "show llm_call / tool_call" checkbox in the side
  panel toggles those entries in the timeline.
- Confirm neither tab locks up the tab or triggers a memory warning — this
  was the original crash.

- [ ] **Step 3: Report results**

If the manual smoke test surfaces a problem (e.g. a root with more overflow
than expected, a status color that reads wrong, search not finding a host),
note it — do not fix silently; that's a signal the aggregation logic in
Tasks 3–4 needs a follow-up fix with its own test, not a one-off tweak.
