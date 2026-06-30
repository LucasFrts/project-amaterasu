# Dashboard Flow Storyline + Map Fixes Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Fix the Map orphan-card bug, make Map edges self-explaining, rewrite Flow as a horizontal card storyline, and make clicking any card explain what happened — all in the React dashboard.

**Architecture:** Pure deterministic JS modules (`storyline.js`, `laneLayout.js`, `explain.js`) feed thin ReactFlow views that reuse the existing `NodeCard` + a rewritten `DetailPanel`. No backend or LLM changes — every explanation is synthesized in the browser from data already in `events`.

**Tech Stack:** React + Vite + ReactFlow + Tailwind; Vitest + @testing-library/react (jsdom). All commands run from `dashboard/frontend/`.

## Global Constraints

- Test runner: `npx vitest run <file>` for one file, `npm test` for the suite. Run from `dashboard/frontend/`.
- Test imports use `vitest` globals already enabled (`environment: jsdom`, `setupFiles: ./src/setupTests.js`).
- ReactFlow in jsdom has no layout engine — mock it in component tests (see the `vi.hoisted` pattern in `src/components/MapView.test.jsx`). Never assert on ReactFlow SVG edge DOM.
- Events may arrive newest-first; every pure model sorts ascending by `ts` defensively.
- Keep all modules pure where the spec says pure: no React, no fetch, no `Date.now()` inside `storyline.js`/`laneLayout.js`/`explain.js`.
- Commit after every task with a `feat(dashboard):` / `fix(dashboard):` message ending with the Co-Authored-By trailer:
  `Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>`

---

### Task 1: Map orphan fix — `applyEvent` ensures the host node

**Files:**
- Modify: `dashboard/frontend/src/graph/patch.js` (`eventToEdges`, `applyEvent`)
- Modify: `dashboard/frontend/src/components/MapView.jsx:29` (pass `apex` to `applyEvent`)
- Test: `dashboard/frontend/src/graph/patch.test.js`

**Interfaces:**
- Produces: `applyEvent(graph, ev, apex)` — third arg `apex` (string, optional). When `ev.host` has no `host:<host>` node yet, synthesizes the host node + a `target:<apex> → host:<host>` containment edge before adding the event. If `apex` is omitted, derives the target id from an existing `target:` node in `graph.nodes`.

- [ ] **Step 1: Write the failing test**

Add to `dashboard/frontend/src/graph/patch.test.js`:

```js
describe('applyEvent host materialization', () => {
  it('creates the host node + target edge for a hosted event on an unseen host', () => {
    const g0 = { nodes: [{ id: 'target:x', type: 'target' }], edges: [] }
    const g = applyEvent(g0, { id: 'e1', host: 'api.x', type: 'tool_run', detail: { tool: 'httpx' } }, 'x')
    expect(g.nodes).toEqual(expect.arrayContaining([
      expect.objectContaining({ id: 'host:api.x', type: 'host', host: 'api.x' }),
    ]))
    expect(g.edges).toEqual(expect.arrayContaining([
      expect.objectContaining({ source: 'target:x', target: 'host:api.x', kind: 'containment' }),
      expect.objectContaining({ source: 'host:api.x', target: 'e1', kind: 'containment' }),
    ]))
    // the event is NOT orphaned: its containment source exists as a node
    const ids = new Set(g.nodes.map((n) => n.id))
    const ev = g.edges.find((e) => e.target === 'e1' && e.kind === 'containment')
    expect(ids.has(ev.source)).toBe(true)
  })

  it('does not duplicate the host node on a second same-host event', () => {
    const g0 = { nodes: [{ id: 'target:x', type: 'target' }], edges: [] }
    let g = applyEvent(g0, { id: 'e1', host: 'api.x', type: 'tool_run', detail: {} }, 'x')
    g = applyEvent(g, { id: 'e2', host: 'api.x', type: 'tool_run', detail: {} }, 'x')
    expect(g.nodes.filter((n) => n.id === 'host:api.x')).toHaveLength(1)
  })

  it('derives the target id from an existing target node when apex is omitted', () => {
    const g0 = { nodes: [{ id: 'target:zz', type: 'target' }], edges: [] }
    const g = applyEvent(g0, { id: 'e1', host: 'api.zz', type: 'tool_run', detail: {} })
    expect(g.edges).toEqual(expect.arrayContaining([
      expect.objectContaining({ source: 'target:zz', target: 'host:api.zz', kind: 'containment' }),
    ]))
  })
})
```

- [ ] **Step 2: Run test to verify it fails**

Run: `npx vitest run src/graph/patch.test.js`
Expected: FAIL — `host:api.x` node not created (orphan), and `target → host` edge missing.

- [ ] **Step 3: Write minimal implementation**

In `dashboard/frontend/src/graph/patch.js`, replace `applyEvent` (and keep everything else) with a host-ensuring version:

```js
function targetIdFrom(graph, apex) {
  if (apex) return `target:${apex}`
  const t = graph.nodes.find((n) => n.type === 'target')
  return t ? t.id : null
}

export function applyEvent(graph, ev, apex) {
  if (!ev || !ev.id) return graph
  if (INFRA_TYPES.has(ev.type)) return graph       // infra -> status bar/pulse, never a node
  let nodes = graph.nodes
  let edges = graph.edges
  const ids = new Set(nodes.map((n) => n.id))

  // Materialize the owning host node if a hosted event arrives before its host
  // (live SSE path; the backend's build_graph does this via ensure_host).
  if (ev.host) {
    const hid = `host:${ev.host}`
    if (!ids.has(hid)) {
      nodes = [...nodes, { id: hid, type: 'host', host: ev.host, ts: ev.ts ?? null, phase: null, data: {} }]
      ids.add(hid)
      const tid = targetIdFrom(graph, apex)
      if (tid) edges = [...edges, { id: `${tid}->${hid}`, source: tid, target: hid, kind: 'containment' }]
    }
  }

  if (ids.has(ev.id)) return { nodes, edges }       // idempotent
  const node = eventToNode(ev)
  const edgeIds = new Set(edges.map((e) => e.id))
  const newEdges = eventToEdges(ev, new Set([...ids, ev.id])).filter((e) => !edgeIds.has(e.id))
  return { nodes: [...nodes, node], edges: [...edges, ...newEdges] }
}
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `npx vitest run src/graph/patch.test.js`
Expected: PASS (all, including the pre-existing `applyEvent` tests).

- [ ] **Step 5: Thread `apex` from MapView**

In `dashboard/frontend/src/components/MapView.jsx`, change the SSE handler (currently line 29) from:

```js
setGraph((g) => applyEvent(g, ev))
```
to:
```js
setGraph((g) => applyEvent(g, ev, apex))
```

- [ ] **Step 6: Run the full suite to confirm no regression**

Run: `npm test`
Expected: PASS.

- [ ] **Step 7: Commit**

```bash
git add src/graph/patch.js src/graph/patch.test.js src/components/MapView.jsx
git commit -m "fix(dashboard): materialize host node on live SSE so Map tool_run cards keep a domain parent

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

### Task 2: Legible edge semantics — label/style sequence & causal edges

**Files:**
- Modify: `dashboard/frontend/src/graph/layout.js` (`layoutGraph` edge mapping)
- Test: `dashboard/frontend/src/graph/layout.test.js`

**Interfaces:**
- Produces: ReactFlow edges where `kind: 'sequence'` carries `label: 'then'`, a dashed sky stroke, and `animated: true`; `kind: 'causal'` is solid violet animated; `kind: 'containment'` is plain grey, no label.

- [ ] **Step 1: Write the failing test**

Add to `dashboard/frontend/src/graph/layout.test.js`:

```js
describe('edge semantics', () => {
  const g = {
    nodes: [{ id: 'a', type: 'tool_run' }, { id: 'b', type: 'tool_run' }, { id: 'c', type: 'finding' }],
    edges: [
      { id: 's', source: 'a', target: 'b', kind: 'sequence' },
      { id: 'c1', source: 'b', target: 'c', kind: 'causal' },
    ],
  }
  it('labels sequence edges "then" and dashes them', () => {
    const out = layoutGraph(g, 'dag')
    const seq = out.edges.find((e) => e.id === 's')
    expect(seq.label).toBe('then')
    expect(seq.style.strokeDasharray).toBeDefined()
    expect(seq.style.stroke).toBe('#0ea5e9')
  })
  it('renders causal edges solid violet, no label', () => {
    const out = layoutGraph(g, 'dag')
    const ca = out.edges.find((e) => e.id === 'c1')
    expect(ca.style.stroke).toBe('#7c3aed')
    expect(ca.label).toBeUndefined()
  })
})
```

- [ ] **Step 2: Run test to verify it fails**

Run: `npx vitest run src/graph/layout.test.js`
Expected: FAIL — `seq.label` undefined, no `strokeDasharray`.

- [ ] **Step 3: Write minimal implementation**

In `dashboard/frontend/src/graph/layout.js`, replace the `rfEdges` mapping block (currently lines 10-15) with:

```js
  const EDGE_STROKE = { containment: '#334155', causal: '#7c3aed', sequence: '#0ea5e9' }
  const rfEdges = graph.edges.map((e) => {
    const stroke = EDGE_STROKE[e.kind] || '#334155'
    const edge = {
      id: e.id, source: e.source, target: e.target,
      animated: e.kind === 'causal' || e.kind === 'sequence',
      style: { stroke, ...(e.kind === 'sequence' ? { strokeDasharray: '4 3' } : {}) },
    }
    if (e.kind === 'sequence') {
      edge.label = 'then'
      edge.labelStyle = { fill: '#64748b', fontSize: 9 }
      edge.labelBgStyle = { fill: '#0f172a' }
    }
    return edge
  })
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `npx vitest run src/graph/layout.test.js`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add src/graph/layout.js src/graph/layout.test.js
git commit -m "feat(dashboard): label Map sequence edges 'then' and distinguish causal vs containment

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

### Task 3: `flow/storyline.js` — events → milestone storyline

**Files:**
- Create: `dashboard/frontend/src/flow/storyline.js`
- Test: `dashboard/frontend/src/flow/storyline.test.js`

**Interfaces:**
- Produces: `buildStoryline(events)` → `{ spine: [Card], lanes: [{ host, cards: [Card] }], edges: [{ id, source, target, kind }] }` where
  `Card = { id, type, host, phase, label, actions, subEvents, detail }`.
  `type` is a `NodeCard`-compatible string (`'host'`, `'finding'`, `'decision'`, `'consult'`, or `'phase'`/`'recon'`/`'domains'` for milestone rollups).
  Edge `kind` ∈ `'sequence' | 'fork'`.

Definitions used below:
- ROLLUP types (folded into the enclosing phase card, never their own card): `tool_run`, `tool_call`, `llm_call`, `reasoning`.
- STANDALONE milestone types (own card): `finding`, `decision`, `consult`, `loop_detected`, `limit_hit`.
- INFRA (ignored for cards): `session_start`, `session_end`, `heartbeat`. `phase_change` drives phase boundaries.

- [ ] **Step 1: Write the failing test**

Create `dashboard/frontend/src/flow/storyline.test.js`:

```js
import { describe, it, expect } from 'vitest'
import { buildStoryline } from './storyline'

const T = (s) => `2026-06-30T00:00:${String(s).padStart(2, '0')}Z`
const EV = [
  { id: 'e0', ts: T(0), host: null, phase: 'recon', type: 'phase_change', detail: {} },
  { id: 'e1', ts: T(1), host: null, phase: 'recon', type: 'tool_run', detail: { tool: 'subfinder', exit: 0 } },
  { id: 'e2', ts: T(2), host: 'api.x', phase: 'triage', type: 'phase_change', detail: {} },
  { id: 'e3', ts: T(3), host: 'api.x', phase: 'triage', type: 'tool_run', detail: { tool: 'httpx', exit: 0 } },
  { id: 'e4', ts: T(4), host: 'api.x', phase: 'hunt', type: 'phase_change', detail: {} },
  { id: 'e5', ts: T(5), host: 'api.x', phase: 'hunt', type: 'tool_run', detail: { tool: 'nuclei', exit: 0 } },
  { id: 'e6', ts: T(6), host: 'api.x', phase: 'hunt', type: 'reasoning', detail: { summary: 'redirect reaches metadata' } },
  { id: 'e7', ts: T(7), host: 'api.x', phase: 'hunt', type: 'finding', detail: { vuln_class: 'ssrf', confirmed: true } },
  { id: 'e8', ts: T(8), host: 'cdn.x', phase: 'triage', type: 'tool_run', detail: { tool: 'httpx', exit: 0 } },
]

describe('buildStoryline', () => {
  it('starts the spine with a recon card and a domains-listed card', () => {
    const s = buildStoryline(EV)
    expect(s.spine[0].type).toBe('recon')
    expect(s.spine.some((c) => c.type === 'domains')).toBe(true)
    const domains = s.spine.find((c) => c.type === 'domains')
    expect(domains.label).toMatch(/2 dom/i)   // api.x + cdn.x
  })

  it('makes one lane per host, each starting with a domain card', () => {
    const s = buildStoryline(EV)
    expect(s.lanes.map((l) => l.host)).toEqual(['api.x', 'cdn.x'])
    expect(s.lanes[0].cards[0].type).toBe('host')
    expect(s.lanes[0].cards[0].host).toBe('api.x')
  })

  it('collapses tool/reasoning into the enclosing phase card with an action count', () => {
    const s = buildStoryline(EV)
    const huntCard = s.lanes[0].cards.find((c) => c.type === 'phase' && c.phase === 'hunt')
    expect(huntCard.actions).toBe(2)                         // nuclei + reasoning
    expect(huntCard.subEvents.map((e) => e.id)).toEqual(['e5', 'e6'])
    expect(huntCard.label).toMatch(/hunt/i)
    expect(huntCard.label).toMatch(/2/)
  })

  it('keeps finding as its own standalone card', () => {
    const s = buildStoryline(EV)
    const cards = s.lanes[0].cards
    expect(cards.some((c) => c.type === 'finding' && c.detail.vuln_class === 'ssrf')).toBe(true)
  })

  it('forks from domains-listed to each lane domain card and chains lane cards', () => {
    const s = buildStoryline(EV)
    const domainsId = s.spine.find((c) => c.type === 'domains').id
    expect(s.edges).toEqual(expect.arrayContaining([
      expect.objectContaining({ source: domainsId, target: s.lanes[0].cards[0].id, kind: 'fork' }),
    ]))
    // lane chain: domain -> triage -> hunt -> finding (sequence)
    const laneIds = s.lanes[0].cards.map((c) => c.id)
    expect(s.edges).toEqual(expect.arrayContaining([
      expect.objectContaining({ source: laneIds[0], target: laneIds[1], kind: 'sequence' }),
    ]))
  })

  it('returns empty structure for no events', () => {
    expect(buildStoryline([])).toEqual({ spine: [], lanes: [], edges: [] })
  })
})
```

- [ ] **Step 2: Run test to verify it fails**

Run: `npx vitest run src/flow/storyline.test.js`
Expected: FAIL — `buildStoryline` not defined.

- [ ] **Step 3: Write minimal implementation**

Create `dashboard/frontend/src/flow/storyline.js`:

```js
// Pure: events -> a sparse, horizontal "storyline" of milestone cards.
// A shared spine (recon -> domains listed) forks into one lane (raia) per host;
// each lane starts with a domain card and flows through one card per phase, with
// tool/llm/reasoning noise collapsed into the enclosing phase card.
const INFRA = new Set(['session_start', 'session_end', 'heartbeat'])
const ROLLUP = new Set(['tool_run', 'tool_call', 'llm_call', 'reasoning'])
const STANDALONE = new Set(['finding', 'decision', 'consult', 'loop_detected', 'limit_hit'])

const tsKey = (e) => e.ts ?? ''

function phaseLabel(phase, actions) {
  const name = (phase || 'fase')
  const cap = name.charAt(0).toUpperCase() + name.slice(1)
  return actions ? `${cap} · ${actions} ações` : cap
}

export function buildStoryline(events) {
  const sorted = [...(events || [])].filter((e) => e && e.id)
    .sort((a, b) => (tsKey(a) > tsKey(b) ? 1 : tsKey(a) < tsKey(b) ? -1 : 0))
  if (!sorted.length) return { spine: [], lanes: [], edges: [] }

  const hostOrder = []
  const seenHost = new Set()
  for (const e of sorted) {
    if (e.host && !seenHost.has(e.host)) { seenHost.add(e.host); hostOrder.push(e.host) }
  }

  // ---- Spine (global / host-less) ----
  const spine = []
  spine.push({ id: 's:recon', type: 'recon', host: null, phase: 'recon',
    label: 'Recon iniciado', actions: 0, subEvents: [], detail: {} })
  spine.push({ id: 's:domains', type: 'domains', host: null, phase: 'recon',
    label: `${hostOrder.length} domínios listados`, actions: 0, subEvents: [], detail: { hosts: hostOrder } })

  // ---- Lanes (per host) ----
  const lanes = hostOrder.map((host) => ({ host, cards: [] }))
  const laneByHost = new Map(lanes.map((l) => [l.host, l]))

  for (const host of hostOrder) {
    const lane = laneByHost.get(host)
    lane.cards.push({ id: `h:${host}`, type: 'host', host, phase: null,
      label: host, actions: 0, subEvents: [], detail: {} })

    const hostEvents = sorted.filter((e) => e.host === host && !INFRA.has(e.type))
    let phaseCard = null
    for (const e of hostEvents) {
      if (STANDALONE.has(e.type)) {
        phaseCard = null
        lane.cards.push({ id: e.id, type: e.type, host, phase: e.phase || null,
          label: standaloneLabel(e), actions: 0, subEvents: [], detail: e.detail || {} })
        continue
      }
      if (e.type === 'phase_change') { phaseCard = null; continue }
      if (ROLLUP.has(e.type)) {
        const phase = e.phase || 'fase'
        if (!phaseCard || phaseCard.phase !== phase) {
          phaseCard = { id: `p:${host}:${phase}:${e.id}`, type: 'phase', host, phase,
            label: phaseLabel(phase, 0), actions: 0, subEvents: [], detail: {} }
          lane.cards.push(phaseCard)
        }
        phaseCard.subEvents.push(e)
        phaseCard.actions = phaseCard.subEvents.length
        phaseCard.label = phaseLabel(phase, phaseCard.actions)
      }
    }
  }

  // ---- Edges ----
  const edges = []
  for (let i = 1; i < spine.length; i++) {
    edges.push({ id: `${spine[i - 1].id}~>${spine[i].id}`, source: spine[i - 1].id, target: spine[i].id, kind: 'sequence' })
  }
  const domainsId = 's:domains'
  for (const lane of lanes) {
    if (!lane.cards.length) continue
    edges.push({ id: `${domainsId}->${lane.cards[0].id}`, source: domainsId, target: lane.cards[0].id, kind: 'fork' })
    for (let i = 1; i < lane.cards.length; i++) {
      edges.push({ id: `${lane.cards[i - 1].id}~>${lane.cards[i].id}`, source: lane.cards[i - 1].id, target: lane.cards[i].id, kind: 'sequence' })
    }
  }

  return { spine, lanes, edges }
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
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `npx vitest run src/flow/storyline.test.js`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add src/flow/storyline.js src/flow/storyline.test.js
git commit -m "feat(dashboard): buildStoryline — events to horizontal milestone storyline model

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

### Task 4: `flow/laneLayout.js` — storyline → positioned ReactFlow graph

**Files:**
- Create: `dashboard/frontend/src/flow/laneLayout.js`
- Test: `dashboard/frontend/src/flow/laneLayout.test.js`

**Interfaces:**
- Consumes: `buildStoryline` output `{ spine, lanes, edges }` (Task 3).
- Produces: `layoutStoryline(storyline, { colW = 260, laneH = 120 } = {})` → `{ nodes, edges }` where each node is `{ id, type: 'card', data: { ...card }, position: { x, y }, width, height }` and edges are ReactFlow edges with `kind`-based stroke (`fork` and `sequence` → sky `#0ea5e9` dashed+animated; default grey).

- [ ] **Step 1: Write the failing test**

Create `dashboard/frontend/src/flow/laneLayout.test.js`:

```js
import { describe, it, expect } from 'vitest'
import { layoutStoryline } from './laneLayout'
import { buildStoryline } from './storyline'

const T = (s) => `2026-06-30T00:00:${String(s).padStart(2, '0')}Z`
const EV = [
  { id: 'e1', ts: T(1), host: null, phase: 'recon', type: 'tool_run', detail: { tool: 'subfinder' } },
  { id: 'e2', ts: T(2), host: 'api.x', phase: 'triage', type: 'tool_run', detail: { tool: 'httpx' } },
  { id: 'e3', ts: T(3), host: 'cdn.x', phase: 'triage', type: 'tool_run', detail: { tool: 'httpx' } },
]

describe('layoutStoryline', () => {
  it('places the spine on lane 0 (y=0) and each host on its own row', () => {
    const out = layoutStoryline(buildStoryline(EV), { laneH: 120 })
    const recon = out.nodes.find((n) => n.id === 's:recon')
    const apiDomain = out.nodes.find((n) => n.id === 'h:api.x')
    const cdnDomain = out.nodes.find((n) => n.id === 'h:cdn.x')
    expect(recon.position.y).toBe(0)
    expect(apiDomain.position.y).toBe(120)
    expect(cdnDomain.position.y).toBe(240)
  })

  it('puts a domain card to the right of the spine and increases x along a lane', () => {
    const out = layoutStoryline(buildStoryline(EV), { colW: 260 })
    const apiDomain = out.nodes.find((n) => n.id === 'h:api.x')
    const apiPhase = out.nodes.find((n) => n.data.type === 'phase' && n.data.host === 'api.x')
    expect(apiDomain.position.x).toBeGreaterThan(0)
    expect(apiPhase.position.x).toBeGreaterThan(apiDomain.position.x)
  })

  it('shapes every node for NodeCard (type:card, data carries the card)', () => {
    const out = layoutStoryline(buildStoryline(EV))
    for (const n of out.nodes) {
      expect(n.type).toBe('card')
      expect(n.data.label).toBeDefined()
      expect(typeof n.position.x).toBe('number')
    }
  })
})
```

- [ ] **Step 2: Run test to verify it fails**

Run: `npx vitest run src/flow/laneLayout.test.js`
Expected: FAIL — `layoutStoryline` not defined.

- [ ] **Step 3: Write minimal implementation**

Create `dashboard/frontend/src/flow/laneLayout.js`:

```js
// Pure: storyline -> deterministic horizontal swimlane positions for ReactFlow.
// x = column index * colW ; y = lane index * laneH. Spine is lane 0; each host
// is its own row. The lane's domain card sits in the column just right of the
// spine, and subsequent phase/milestone cards march further right.
const W = 220, H = 76

export function layoutStoryline(storyline, { colW = 260, laneH = 120 } = {}) {
  const { spine = [], lanes = [], edges = [] } = storyline || {}
  const nodes = []

  spine.forEach((card, i) => {
    nodes.push(mkNode(card, i * colW, 0))
  })

  const spineCols = spine.length            // lane cards begin in this column
  lanes.forEach((lane, li) => {
    lane.cards.forEach((card, ci) => {
      nodes.push(mkNode(card, (spineCols + ci) * colW, (li + 1) * laneH))
    })
  })

  const rfEdges = edges.map((e) => {
    const flowing = e.kind === 'sequence' || e.kind === 'fork'
    return {
      id: e.id, source: e.source, target: e.target, animated: flowing,
      style: { stroke: flowing ? '#0ea5e9' : '#334155', ...(flowing ? { strokeDasharray: '4 3' } : {}) },
    }
  })

  return { nodes, edges: rfEdges }
}

function mkNode(card, x, y) {
  return { id: card.id, type: 'card', data: { ...card }, position: { x, y }, width: W, height: H }
}
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `npx vitest run src/flow/laneLayout.test.js`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add src/flow/laneLayout.js src/flow/laneLayout.test.js
git commit -m "feat(dashboard): layoutStoryline — deterministic horizontal swimlane positions

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

### Task 5: `explain.js` — synthesize the "what happened" narrative

**Files:**
- Create: `dashboard/frontend/src/explain.js`
- Test: `dashboard/frontend/src/explain.test.js`

**Interfaces:**
- Produces: `explain(node, { neighbors = {}, subEvents = [] } = {})` → `{ headline, lines: [string], quotes: [string], outcome }`.
  `node` is a card/graph-node `data` object (`{ type, host, phase, label, detail, subEvents? }`).
  `neighbors = { prev: {label, detail}|null, next: {label}|null, index, count }` (Map raw nodes).
  `subEvents` defaults to `node.subEvents` when present (Flow milestone cards).

- [ ] **Step 1: Write the failing test**

Create `dashboard/frontend/src/explain.test.js`:

```js
import { describe, it, expect } from 'vitest'
import { explain } from './explain'

describe('explain — milestone card', () => {
  const card = {
    type: 'phase', host: 'api.x', phase: 'hunt', label: 'Hunt · 3 ações',
    detail: {},
    subEvents: [
      { type: 'tool_run', detail: { tool: 'nuclei', exit: 0 } },
      { type: 'tool_run', detail: { tool: 'sqlmap', exit: 0 } },
      { type: 'reasoning', detail: { summary: 'redirect reaches internal metadata' } },
    ],
  }
  it('headlines the host + phase and counts actions with tool names', () => {
    const r = explain(card)
    expect(r.headline).toMatch(/api\.x/)
    expect(r.headline).toMatch(/hunt/i)
    expect(r.lines.join(' ')).toMatch(/nuclei/)
    expect(r.lines.join(' ')).toMatch(/sqlmap/)
  })
  it('quotes the latest reasoning summary', () => {
    const r = explain(card)
    expect(r.quotes.join(' ')).toMatch(/internal metadata/)
  })
})

describe('explain — raw Map node with neighbors', () => {
  const node = { type: 'tool_run', host: 'api.x', phase: 'hunt', detail: { tool: 'nuclei', exit: 0 } }
  it('explains the step position and the prev/next relation', () => {
    const r = explain(node, {
      neighbors: { prev: { label: 'httpx → exit 0' }, next: { label: 'sqlmap → exit 0' }, index: 1, count: 3 },
    })
    expect(r.lines.join(' ')).toMatch(/2\/3/)              // step 2 of 3
    expect(r.lines.join(' ')).toMatch(/after .*httpx/)
    expect(r.lines.join(' ')).toMatch(/before .*sqlmap/)
  })
})

describe('explain — finding', () => {
  it('states the outcome', () => {
    const r = explain({ type: 'finding', host: 'api.x', detail: { vuln_class: 'ssrf', confirmed: true } })
    expect(r.outcome).toMatch(/ssrf/i)
    expect(r.outcome).toMatch(/✓|confirmad/i)
  })
})
```

- [ ] **Step 2: Run test to verify it fails**

Run: `npx vitest run src/explain.test.js`
Expected: FAIL — `explain` not defined.

- [ ] **Step 3: Write minimal implementation**

Create `dashboard/frontend/src/explain.js`:

```js
// Pure: turn a selected card/node (+ context) into a human narrative. No React,
// no fetch. All inputs already live in events — nothing is invented.
const ROLLUP = new Set(['tool_run', 'tool_call', 'llm_call', 'reasoning'])

export function explain(node, { neighbors = {}, subEvents } = {}) {
  const d = (node && node.detail) || {}
  const subs = subEvents || node?.subEvents || []
  const headline = headlineFor(node, d)
  const lines = []
  const quotes = []
  let outcome = ''

  // Milestone rollup (Flow phase card): summarize the collapsed sub-events.
  if (subs.length) {
    const tools = subs.filter((e) => ROLLUP.has(e.type))
      .map((e) => (e.detail && (e.detail.tool || e.detail.name || e.detail.model)) || e.type)
    if (tools.length) lines.push(`${tools.length} ações: ${[...new Set(tools)].join(', ')}`)
    const exits = subs.filter((e) => e.detail && e.detail.exit !== undefined && e.detail.exit !== 0)
    if (exits.length) lines.push(`${exits.length} com exit ≠ 0`)
    const reason = [...subs].reverse().find((e) => e.type === 'reasoning' && e.detail && e.detail.summary)
    if (reason) quotes.push(reason.detail.summary)
    const advice = [...subs].reverse().find((e) => e.type === 'consult' && e.detail && (e.detail.advice || e.detail.reason))
    if (advice) quotes.push(advice.detail.advice || advice.detail.reason)
  }

  // Raw Map node: explain position + relation to neighbors.
  const { prev, next, index, count } = neighbors
  if (count) {
    lines.push(`step ${index + 1}/${count}${node.host ? ` em ${node.host}` : ''}${node.phase ? ` (${node.phase})` : ''}`)
    if (prev) lines.push(`depois de: ${prev.label}`)
    if (next) lines.push(`antes de: ${next.label}`)
  }

  // Direct detail for self-contained milestones.
  switch (node?.type) {
    case 'finding':
      outcome = `${d.vuln_class || 'finding'} ${d.confirmed ? '✓ confirmado' : '? não confirmado'}`
      if (d.severity) lines.push(`severidade: ${d.severity}`)
      if (d.url) lines.push(d.url)
      break
    case 'consult':
      if (d.advice) quotes.push(d.advice)
      if (d.reason) lines.push(`motivo: ${d.reason}`)
      break
    case 'decision':
      if (d.reason) lines.push(d.reason)
      break
    case 'tool_run':
      if (d.tool) lines.push(`${d.tool} → exit ${d.exit}`)
      break
    default:
      break
  }
  return { headline, lines, quotes, outcome }
}

function headlineFor(node, d) {
  if (!node) return ''
  switch (node.type) {
    case 'phase': return `${capitalize(node.phase || 'fase')} em ${node.host || ''}`.trim()
    case 'host': return node.host || node.label || ''
    case 'recon': return 'Recon iniciado'
    case 'domains': return node.label || 'Domínios listados'
    case 'finding': return `${d.vuln_class || 'finding'} ${d.confirmed ? '✓' : '?'}`
    default: return node.label || node.type || ''
  }
}

const capitalize = (s) => (s ? s.charAt(0).toUpperCase() + s.slice(1) : s)
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `npx vitest run src/explain.test.js`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add src/explain.js src/explain.test.js
git commit -m "feat(dashboard): explain() — synthesize a what-happened narrative from event data

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

### Task 6: Rewrite `DetailPanel` to render the narrative

**Files:**
- Modify: `dashboard/frontend/src/components/DetailPanel.jsx` (full rewrite)
- Modify: `dashboard/frontend/src/components/DetailPanel.test.jsx` (rewrite assertions)

**Interfaces:**
- Consumes: `explain(...)` (Task 5).
- Produces: `<DetailPanel selected apex onClose neighbors subEvents />`. `selected` shape unchanged (`{ id, type, host, data, phase?, label?, detail? }`); new optional props `neighbors` and `subEvents` forwarded to `explain`. The component reads detail from `selected.detail ?? selected.data` (Flow cards carry `detail`; Map nodes carry `data`).

- [ ] **Step 1: Write the failing test**

Replace `dashboard/frontend/src/components/DetailPanel.test.jsx` with:

```js
import { render, screen } from '@testing-library/react'
import { describe, it, expect } from 'vitest'
import DetailPanel from './DetailPanel'

describe('DetailPanel', () => {
  it('renders the explain headline and action lines for a milestone card', () => {
    render(<DetailPanel apex="x" onClose={() => {}}
      selected={{ id: 'p1', type: 'phase', host: 'api.x', phase: 'hunt', label: 'Hunt · 2 ações',
        detail: {},
        subEvents: [
          { type: 'tool_run', detail: { tool: 'nuclei', exit: 0 } },
          { type: 'reasoning', detail: { summary: 'reaches metadata' } },
        ] }} />)
    expect(screen.getByText(/api\.x/)).toBeInTheDocument()
    expect(screen.getByText(/nuclei/)).toBeInTheDocument()
    expect(screen.getByText(/reaches metadata/)).toBeInTheDocument()
  })

  it('explains a raw Map node relation via neighbors prop', () => {
    render(<DetailPanel apex="x" onClose={() => {}}
      neighbors={{ prev: { label: 'httpx → exit 0' }, next: null, index: 1, count: 2 }}
      selected={{ id: 'e2', type: 'tool_run', host: 'api.x', data: { tool: 'nuclei', exit: 0 } }} />)
    expect(screen.getByText(/2\/2/)).toBeInTheDocument()
    expect(screen.getByText(/httpx/)).toBeInTheDocument()
  })

  it('keeps the raw JSON available behind a details toggle', () => {
    render(<DetailPanel apex="x" onClose={() => {}}
      selected={{ id: 'e2', type: 'tool_run', host: 'api.x', data: { tool: 'nuclei', exit: 0 } }} />)
    expect(screen.getByText('raw')).toBeInTheDocument()
  })

  it('returns null when nothing selected', () => {
    const { container } = render(<DetailPanel apex="x" onClose={() => {}} selected={null} />)
    expect(container).toBeEmptyDOMElement()
  })
})
```

- [ ] **Step 2: Run test to verify it fails**

Run: `npx vitest run src/components/DetailPanel.test.jsx`
Expected: FAIL — old panel renders field labels, not the narrative; no `raw` toggle.

- [ ] **Step 3: Write minimal implementation**

Replace `dashboard/frontend/src/components/DetailPanel.jsx` with:

```jsx
import SteerForm from './SteerForm'
import { postDirective } from '../api'
import { explain } from '../explain'

export default function DetailPanel({ selected, apex, onClose, neighbors, subEvents }) {
  if (!selected) return null
  const { type, host, id } = selected
  const detail = selected.detail ?? selected.data ?? {}
  const node = { type, host, phase: selected.phase, label: selected.label, detail, subEvents: selected.subEvents }
  const { headline, lines, quotes, outcome } = explain(node, { neighbors, subEvents })

  return (
    <aside className="absolute top-0 right-0 h-full w-80 bg-slate-900/95 border-l border-slate-800 p-4 overflow-auto text-sm">
      <button onClick={onClose} className="text-cyan-400 text-xs mb-2">close ✕</button>
      <h3 className="font-semibold text-slate-200">{headline || type}</h3>
      {host && <p className="text-slate-400 text-xs">{host}</p>}

      {outcome && <p className="mt-2 text-emerald-300">{outcome}</p>}

      {lines.length > 0 && (
        <ul className="mt-2 space-y-1 text-slate-200 text-xs list-none">
          {lines.map((l, i) => <li key={i}>{l}</li>)}
        </ul>
      )}

      {quotes.length > 0 && (
        <div className="mt-3 space-y-1">
          {quotes.map((q, i) => (
            <blockquote key={i} className="border-l-2 border-slate-600 pl-2 text-slate-300 text-xs italic">“{q}”</blockquote>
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

- [ ] **Step 4: Run tests to verify they pass**

Run: `npx vitest run src/components/DetailPanel.test.jsx`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add src/components/DetailPanel.jsx src/components/DetailPanel.test.jsx
git commit -m "feat(dashboard): DetailPanel renders explain() narrative + raw fallback

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

### Task 7: Rewrite `FlowView` as a ReactFlow card storyline

**Files:**
- Modify: `dashboard/frontend/src/components/FlowView.jsx` (full rewrite)
- Modify: `dashboard/frontend/src/components/nodes/NodeCard.jsx` (prefer explicit `data.label`)
- Modify: `dashboard/frontend/src/components/FlowView.test.jsx` (rewrite for cards)

**Interfaces:**
- Consumes: `buildStoryline` (Task 3), `layoutStoryline` (Task 4), `NodeCard`, `DetailPanel` (Task 6).
- Produces: `<FlowView apex events />` rendering a ReactFlow canvas of cards; clicking a card opens `DetailPanel` with the card's `subEvents`.

- [ ] **Step 1: Make NodeCard honor an explicit label (so milestone cards show "Hunt · 3 ações")**

In `dashboard/frontend/src/components/nodes/NodeCard.jsx`, change the title line inside `NodeCard` from:

```jsx
  const title = semanticLabel(type, host, d)
```
to:
```jsx
  const title = data.label || semanticLabel(type, host, d)
```

(`data` is the node-data object already destructured at the top: `const { type, host, active, data: d = {} } = data` — add the `label` read after it, i.e. reference `data.label`. Map nodes carry no `data.label`, so they keep semantic titles.)

- [ ] **Step 2: Write the failing test**

Replace `dashboard/frontend/src/components/FlowView.test.jsx` with:

```jsx
import { render, screen, fireEvent } from '@testing-library/react'
import { describe, it, expect, vi } from 'vitest'

// ReactFlow has no layout engine in jsdom — render nodes/edges as simple DOM so
// we can assert on card labels and click handling without the SVG canvas.
vi.mock('reactflow', () => ({
  __esModule: true,
  default: ({ nodes, onNodeClick }) => (
    <div data-testid="rf">
      {nodes.map((n) => (
        <button key={n.id} data-testid="card" onClick={() => onNodeClick({}, n)}>
          {n.data.label}
        </button>
      ))}
    </div>
  ),
  Background: () => null, Controls: () => null, MiniMap: () => null,
}))

import FlowView from './FlowView'

const T = (s) => `2026-06-30T00:00:${String(s).padStart(2, '0')}Z`
const EV = [
  { id: 'e1', ts: T(1), host: null, phase: 'recon', type: 'tool_run', detail: { tool: 'subfinder' } },
  { id: 'e2', ts: T(2), host: 'api.x', phase: 'hunt', type: 'tool_run', detail: { tool: 'nuclei', exit: 0 } },
  { id: 'e3', ts: T(3), host: 'api.x', phase: 'hunt', type: 'reasoning', detail: { summary: 'reaches metadata' } },
]

describe('FlowView', () => {
  it('renders milestone cards (recon, domain, phase) — not glyph dots', () => {
    render(<FlowView apex="x" events={EV} />)
    expect(screen.getByText('Recon iniciado')).toBeInTheDocument()
    expect(screen.getByText('api.x')).toBeInTheDocument()
    expect(screen.getByText(/Hunt · 2 ações/)).toBeInTheDocument()
  })

  it('opens the detail panel with the card narrative on click', () => {
    render(<FlowView apex="x" events={EV} />)
    fireEvent.click(screen.getByText(/Hunt · 2 ações/))
    expect(screen.getByText(/reaches metadata/)).toBeInTheDocument()
  })

  it('shows the empty state when no events', () => {
    render(<FlowView apex="x" events={[]} />)
    expect(screen.getByText(/waiting for activity/i)).toBeInTheDocument()
  })
})
```

- [ ] **Step 3: Run test to verify it fails**

Run: `npx vitest run src/components/FlowView.test.jsx`
Expected: FAIL — old `FlowView` renders SVG glyphs, no card labels.

- [ ] **Step 4: Write minimal implementation**

Replace `dashboard/frontend/src/components/FlowView.jsx` with:

```jsx
import { useMemo, useState } from 'react'
import ReactFlow, { Background, Controls, MiniMap } from 'reactflow'
import 'reactflow/dist/style.css'
import { buildStoryline } from '../flow/storyline'
import { layoutStoryline } from '../flow/laneLayout'
import NodeCard from './nodes/NodeCard'
import DetailPanel from './DetailPanel'

const nodeTypes = { card: NodeCard }

export default function FlowView({ apex, events }) {
  const [selected, setSelected] = useState(null)
  const story = useMemo(() => buildStoryline(events), [events])
  const view = useMemo(() => layoutStoryline(story), [story])

  if (!story.spine.length && !story.lanes.length) {
    return <div className="h-[70vh] w-full border border-slate-800 rounded-lg flex items-center justify-center text-slate-500">waiting for activity…</div>
  }

  return (
    <div className="h-[70vh] w-full border border-slate-800 rounded-lg relative">
      <ReactFlow nodes={view.nodes} edges={view.edges} nodeTypes={nodeTypes}
                 onNodeClick={(_, n) => setSelected({ ...n.data, id: n.id })} fitView minZoom={0.1}>
        <Background color="#1e293b" gap={20} />
        <MiniMap pannable zoomable className="!bg-slate-900" />
        <Controls />
      </ReactFlow>
      <DetailPanel selected={selected} apex={apex}
                   subEvents={selected?.subEvents}
                   onClose={() => setSelected(null)} />
    </div>
  )
}
```

- [ ] **Step 5: Run tests to verify they pass**

Run: `npx vitest run src/components/FlowView.test.jsx src/components/nodes/NodeCard.test.jsx`
Expected: PASS (NodeCard tests still green — Map nodes keep semantic titles).

- [ ] **Step 6: Commit**

```bash
git add src/components/FlowView.jsx src/components/nodes/NodeCard.jsx src/components/FlowView.test.jsx
git commit -m "feat(dashboard): rewrite Flow as a horizontal ReactFlow card storyline

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

### Task 8: Wire Map's `DetailPanel` to neighbor context

**Files:**
- Modify: `dashboard/frontend/src/components/MapView.jsx` (compute neighbors, pass to `DetailPanel`)
- Modify: `dashboard/frontend/src/components/MapView.test.jsx` (add neighbor assertion)

**Interfaces:**
- Consumes: `sequenceEdges` (already imported in MapView), `explain` via `DetailPanel` (Task 6).
- Produces: when a Map node is selected, MapView passes `neighbors = { prev, next, index, count }` derived from the selected host's sequence chain.

- [ ] **Step 1: Write the failing test**

Add to `dashboard/frontend/src/components/MapView.test.jsx` (inside the existing top-level `describe`, after the existing tests — keep the file's existing mocks):

```js
  it('passes neighbor context so the panel explains a node relation', async () => {
    fetchGraph.mockResolvedValue({
      nodes: [
        { id: 'target:x', type: 'target' },
        { id: 'host:api.x', type: 'host', host: 'api.x' },
        { id: 'e1', type: 'tool_run', host: 'api.x', ts: '2026-06-30T00:00:01Z', data: { tool: 'httpx', exit: 0 } },
        { id: 'e2', type: 'tool_run', host: 'api.x', ts: '2026-06-30T00:00:02Z', data: { tool: 'nuclei', exit: 0 } },
      ],
      edges: [],
    })
    render(<MapView apex="x" />)
    const cards = await screen.findAllByTestId('rf-node')
    fireEvent.click(cards.find((c) => c.textContent.includes('nuclei')))
    expect(await screen.findByText(/depois de:.*httpx/)).toBeInTheDocument()
  })
```

If the existing `MapView.test.jsx` ReactFlow mock does not expose clickable `rf-node` elements with text + an `onNodeClick`, extend the mock's default export to render one `<button data-testid="rf-node" onClick={() => onNodeClick({}, n)}>{label}</button>` per node (mirror the FlowView mock in Task 7). Import `fireEvent` from `@testing-library/react` at the top if not already imported.

- [ ] **Step 2: Run test to verify it fails**

Run: `npx vitest run src/components/MapView.test.jsx`
Expected: FAIL — panel shows no "depois de: httpx" relation (neighbors not passed).

- [ ] **Step 3: Write minimal implementation**

In `dashboard/frontend/src/components/MapView.jsx`, compute neighbors for the selected node from the host's sequence chain and pass them to `DetailPanel`. Add this helper above the component:

```jsx
function neighborsOf(graph, selected) {
  if (!selected || !selected.host) return undefined
  const chain = graph.nodes
    .filter((n) => n.host === selected.host && n.type !== 'host' && n.type !== 'target')
    .sort((a, b) => ((a.ts ?? '') > (b.ts ?? '') ? 1 : (a.ts ?? '') < (b.ts ?? '') ? -1 : 0))
  const i = chain.findIndex((n) => n.id === selected.id)
  if (i === -1) return undefined
  const lbl = (n) => semanticLabel(n.type, n.host, n.data || {})
  return {
    prev: i > 0 ? { label: lbl(chain[i - 1]), detail: chain[i - 1].data } : null,
    next: i < chain.length - 1 ? { label: lbl(chain[i + 1]) } : null,
    index: i, count: chain.length,
  }
}
```

Add `semanticLabel` to the `NodeCard` import at the top of MapView:

```jsx
import NodeCard, { NODE_STYLE, semanticLabel } from './nodes/NodeCard'
```

Then change the `DetailPanel` render at the bottom of the component from:

```jsx
      <DetailPanel selected={selected} apex={apex} onClose={() => setSelected(null)} />
```
to:
```jsx
      <DetailPanel selected={selected} apex={apex}
                   neighbors={neighborsOf(graph, selected)}
                   onClose={() => setSelected(null)} />
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `npx vitest run src/components/MapView.test.jsx`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add src/components/MapView.jsx src/components/MapView.test.jsx
git commit -m "feat(dashboard): Map detail panel explains a node's prev/next relation

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

### Task 9: Delete the dead swimlane model + full-suite green

**Files:**
- Delete: `dashboard/frontend/src/flow/model.js`
- Delete: `dashboard/frontend/src/flow/model.test.js`

**Interfaces:** none (removal only). Confirms nothing still imports `flow/model` or `semanticLabel` from FlowView.

- [ ] **Step 1: Confirm no live imports remain**

Run: `grep -rn "flow/model" src && grep -rn "from './nodes/NodeCard'" src/components/FlowView.jsx; echo "exit:$?"`
Expected: no `flow/model` matches; FlowView no longer imports `semanticLabel` (it imports only the default `NodeCard`). If a match remains, fix that import before deleting.

- [ ] **Step 2: Delete the dead files**

```bash
git rm src/flow/model.js src/flow/model.test.js
```

- [ ] **Step 3: Run the full suite**

Run: `npm test`
Expected: PASS, no references to the deleted module.

- [ ] **Step 4: Build to catch any stray import**

Run: `npm run build`
Expected: build succeeds (no unresolved imports).

- [ ] **Step 5: Commit**

```bash
git add -A
git commit -m "chore(dashboard): drop dead swimlane flow/model superseded by storyline

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Self-Review

**Spec coverage:**
- Work item 1 (Map orphan fix) → Task 1. ✓
- Work item 2 (edge semantics) → Task 2. ✓
- Work item 3 (Flow storyline: `storyline.js`, `laneLayout.js`, `FlowView` rewrite, delete `model.js`) → Tasks 3, 4, 7, 9. ✓
- Work item 4 (explanatory click: `explain.js`, `DetailPanel` rewrite, Map neighbor wiring) → Tasks 5, 6, 8. ✓
- Reuse `NodeCard` + ReactFlow + `DetailPanel` → Tasks 6, 7. ✓
- Synthesized-on-frontend (no backend/LLM change) → no backend task present, by design. ✓

**Placeholder scan:** No TBD/TODO; every code step has complete code.

**Type consistency:** `buildStoryline` Card shape `{ id, type, host, phase, label, actions, subEvents, detail }` is produced in Task 3 and consumed by `layoutStoryline` (Task 4, reads `card.id/.type/.host/.label`), `explain` (Task 5, reads `type/host/phase/label/detail/subEvents`), and `DetailPanel` (Task 6, reads `selected.type/.host/.phase/.label/.detail/.subEvents`). `explain(node, { neighbors, subEvents })` signature matches its callers in Tasks 6/7/8. `applyEvent(graph, ev, apex)` defined Task 1, called with `apex` in Task 1 step 5. `neighborsOf` returns `{ prev, next, index, count }` matching `explain`'s `neighbors` destructuring. Consistent. ✓
