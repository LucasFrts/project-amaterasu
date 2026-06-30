# Flow/Map/Logs Event-Viz Redesign Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Turn the dashboard's event views into a connected, sequential flow — a new Flow tab (dense per-host swimlane timeline), a relabeled Logs tab, and a Map that chains events in order with semantic, expandable cards.

**Architecture:** Pure data-shaping functions (`graph.py` node `ts`, frontend `sequenceEdges`, `flow/model.js`) feed thin render components (`NodeCard`, `FlowView`, `DetailPanel`). Infra events (session/phase/heartbeat) never become cards; they drive a status bar + a host pulse. The Map keeps ReactFlow but derives sequence edges; Flow is plain SVG with a hand-rolled compressed-time scale.

**Tech Stack:** React + ReactFlow + Vite + Vitest/RTL (frontend); Python + pytest (backend `graph.py`). No new dependencies.

## Global Constraints

- No new npm/python dependencies. SVG scale is hand-rolled (no `d3-scale`).
- Infra event types = `session_start`, `session_end`, `phase_change`, `heartbeat` — never rendered as cards/points.
- Work event types = `tool_run`, `tool_call`, `llm_call`, `reasoning`, `consult`, `decision`, `finding`, `loop_detected`, `directive_consumed`, `limit_hit`.
- Frontend tests run from `dashboard/frontend/`: `npx vitest run <path>`.
- Backend tests run from repo root (`amaterasu/`): `python3 -m pytest <path>`.
- Event record shape: `{id, parent, ts, host, phase, type, detail}`. `ts` is ISO-8601 (e.g. `2026-06-30T03:16:49Z`); host-less events have `host: null`.
- Compressed-time scale defaults: `gapClampSec = 5`, `pxPerSec = 8`.

---

### Task 1: Add `ts` (and `phase`) to graph nodes

**Files:**
- Modify: `agent/graph.py` (first-pass node dict, ~line 49)
- Test: `agent/tests/test_graph.py`

**Interfaces:**
- Produces: event nodes from `build_graph` now include `"ts"` and `"phase"` keys (used by the frontend to order/labels). Existing keys unchanged.

- [ ] **Step 1: Write the failing test**

Add to `agent/tests/test_graph.py`:

```python
def test_event_nodes_carry_ts_and_phase():
    g = build_graph(EVENTS, apex="x")
    by_id = {n["id"]: n for n in g["nodes"]}
    assert by_id["e3"]["ts"] == "t3"
    assert by_id["e3"]["phase"] == "fingerprint"
    # structural nodes don't need ts but must not crash
    assert by_id["host:api.x"].get("ts") is None
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_graph.py::test_event_nodes_carry_ts_and_phase -v`
Expected: FAIL (`KeyError: 'ts'` or `None != 't3'`).

- [ ] **Step 3: Write minimal implementation**

In `agent/graph.py`, the first-pass loop currently appends:

```python
        nodes.append({"id": eid, "type": ev.get("type", "event"),
                      "host": ev.get("host"), "label": _label(ev),
                      "data": ev.get("detail") or {}})
```

Change it to:

```python
        nodes.append({"id": eid, "type": ev.get("type", "event"),
                      "host": ev.get("host"), "label": _label(ev),
                      "ts": ev.get("ts"), "phase": ev.get("phase"),
                      "data": ev.get("detail") or {}})
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest agent/tests/test_graph.py -v`
Expected: PASS (all, including the existing ones).

- [ ] **Step 5: Commit**

```bash
git add agent/graph.py agent/tests/test_graph.py
git commit -m "feat(graph): carry ts+phase on event nodes for flow ordering"
```

---

### Task 2: `eventToNode` carries `ts`/`phase` + `sequenceEdges` helper

**Files:**
- Modify: `dashboard/frontend/src/graph/patch.js`
- Test: `dashboard/frontend/src/graph/patch.test.js`

**Interfaces:**
- Consumes: node objects `{id, type, host, ts, data}` (Task 1 shape on initial load; streamed events carry `ts`).
- Produces:
  - `eventToNode(ev)` → `{id, type, host, ts, phase, data}`
  - `sequenceEdges(nodes)` → `[{id, source, target, kind: 'sequence'}]` chaining consecutive work nodes within each lane (`host` value, or `'GLOBAL'` when host is null), ordered by `ts`. Skips `target`/`host` structural nodes. Never crosses lanes.

- [ ] **Step 1: Write the failing test**

Add to `dashboard/frontend/src/graph/patch.test.js`:

```javascript
import { eventToNode, sequenceEdges } from './patch'

describe('eventToNode', () => {
  it('carries ts and phase', () => {
    const n = eventToNode({ id: 'e1', host: 'a.x', ts: 't1', phase: 'hunt', type: 'tool_run', detail: { tool: 'httpx' } })
    expect(n).toMatchObject({ id: 'e1', host: 'a.x', ts: 't1', phase: 'hunt', type: 'tool_run' })
  })
})

describe('sequenceEdges', () => {
  it('chains consecutive work nodes within a host by ts, never crossing hosts', () => {
    const nodes = [
      { id: 'host:a.x', type: 'host', host: 'a.x' },
      { id: 'e1', type: 'tool_run', host: 'a.x', ts: 't1' },
      { id: 'e3', type: 'decision', host: 'a.x', ts: 't3' },
      { id: 'e2', type: 'tool_run', host: 'a.x', ts: 't2' },
      { id: 'g1', type: 'phase_change', host: null, ts: 't0' },
      { id: 'b1', type: 'tool_run', host: 'b.x', ts: 't5' },
    ]
    const edges = sequenceEdges(nodes)
    const pairs = edges.map((e) => [e.source, e.target])
    expect(pairs).toEqual(expect.arrayContaining([['e1', 'e2'], ['e2', 'e3']]))
    // no edge touches b.x (only one node) or crosses a.x<->b.x
    expect(edges.every((e) => e.kind === 'sequence')).toBe(true)
    expect(pairs.some(([s, t]) => (s === 'b1' || t === 'b1'))).toBe(false)
    expect(pairs.some(([s, t]) => /host:/.test(s) || /host:/.test(t))).toBe(false)
  })
})
```

- [ ] **Step 2: Run test to verify it fails**

Run (from `dashboard/frontend/`): `npx vitest run src/graph/patch.test.js`
Expected: FAIL (`sequenceEdges is not a function`; `eventToNode` missing ts/phase).

- [ ] **Step 3: Write minimal implementation**

In `dashboard/frontend/src/graph/patch.js`, replace `eventToNode` and add `sequenceEdges`:

```javascript
export function eventToNode(ev) {
  return { id: ev.id, type: ev.type, host: ev.host ?? null, ts: ev.ts ?? null, phase: ev.phase ?? null, data: ev.detail || {} }
}

const STRUCTURAL = new Set(['target', 'host'])

// Derive a left-to-right chain per lane (host value, or 'GLOBAL' for host-less
// events) ordered by ts. This is the "flow" the raw log lacks (parent is unset
// in practice). Consecutive same-lane work nodes link e_n -> e_{n+1}.
export function sequenceEdges(nodes) {
  const byLane = new Map()
  for (const n of nodes) {
    if (STRUCTURAL.has(n.type)) continue
    const lane = n.host ?? 'GLOBAL'
    if (!byLane.has(lane)) byLane.set(lane, [])
    byLane.get(lane).push(n)
  }
  const edges = []
  for (const group of byLane.values()) {
    const sorted = [...group].sort((a, b) => ((a.ts ?? '') > (b.ts ?? '') ? 1 : (a.ts ?? '') < (b.ts ?? '') ? -1 : 0))
    for (let i = 1; i < sorted.length; i++) {
      edges.push({ id: `${sorted[i - 1].id}~>${sorted[i].id}`, source: sorted[i - 1].id, target: sorted[i].id, kind: 'sequence' })
    }
  }
  return edges
}
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `npx vitest run src/graph/patch.test.js`
Expected: PASS (including existing applyEvent/filterInfraNodes/reduceRuntime tests).

- [ ] **Step 5: Commit**

```bash
git add dashboard/frontend/src/graph/patch.js dashboard/frontend/src/graph/patch.test.js
git commit -m "feat(map): derive per-lane sequence edges; node carries ts/phase"
```

---

### Task 3: Semantic card titles + noise types in NODE_STYLE

**Files:**
- Modify: `dashboard/frontend/src/components/nodes/NodeCard.jsx`
- Test: `dashboard/frontend/src/components/nodes/NodeCard.test.jsx`

**Interfaces:**
- Produces: `NODE_STYLE` gains `llm_call` and `tool_call` keys (so MapView renders a toggle chip and can hide them). `NodeCard` title is the semantic label; raw type is a small caption.

- [ ] **Step 1: Write the failing test**

Add to `dashboard/frontend/src/components/nodes/NodeCard.test.jsx`:

```javascript
import { NODE_STYLE } from './NodeCard'

it('titles tool_run semantically', () => {
  wrap(<NodeCard data={{ type: 'tool_run', host: 'a.x', data: { tool: 'nuclei', exit: 0 } }} />)
  expect(screen.getByText('nuclei → exit 0')).toBeInTheDocument()
})
it('titles a decision semantically', () => {
  wrap(<NodeCard data={{ type: 'decision', host: 'a.x', data: { summary: 'skip xss' } }} />)
  expect(screen.getByText(/decision: skip xss/)).toBeInTheDocument()
})
it('exposes llm_call and tool_call styles for toggling', () => {
  expect(NODE_STYLE.llm_call).toBeTruthy()
  expect(NODE_STYLE.tool_call).toBeTruthy()
})
```

- [ ] **Step 2: Run test to verify it fails**

Run: `npx vitest run src/components/nodes/NodeCard.test.jsx`
Expected: FAIL (no `nuclei → exit 0` title; `NODE_STYLE.llm_call` undefined).

- [ ] **Step 3: Write minimal implementation**

Replace `dashboard/frontend/src/components/nodes/NodeCard.jsx` with:

```jsx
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
}

// Human-readable title per event type. Keep in sync with FlowView tooltips.
export function semanticLabel(type, host, d = {}) {
  switch (type) {
    case 'host':
    case 'target': return host || d.label || ''
    case 'tool_run': return `${d.tool || 'tool'} → exit ${d.exit}`
    case 'tool_call': return `${d.tool || d.name || 'tool call'}`
    case 'llm_call': return `LLM ${d.model || d.phase || 'call'}`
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

export default function NodeCard({ data }) {
  const { type, host, active, data: d = {} } = data
  const style = NODE_STYLE[type] || NODE_STYLE.decision
  const title = semanticLabel(type, host, d)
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

- [ ] **Step 4: Run tests to verify they pass**

Run: `npx vitest run src/components/nodes/NodeCard.test.jsx`
Expected: PASS (incl. the earlier active-pulse tests).

- [ ] **Step 5: Commit**

```bash
git add dashboard/frontend/src/components/nodes/NodeCard.jsx dashboard/frontend/src/components/nodes/NodeCard.test.jsx
git commit -m "feat(map): semantic card titles; style llm_call/tool_call for toggling"
```

---

### Task 4: `DetailPanel` — organized detail, shared by Map + Flow

**Files:**
- Create: `dashboard/frontend/src/components/DetailPanel.jsx`
- Test: `dashboard/frontend/src/components/DetailPanel.test.jsx`

**Interfaces:**
- Consumes: `selected` = `{ id, type, host, data }`.
- Produces: `<DetailPanel selected={selected} apex={apex} onClose={fn} />` — renders known fields as labeled rows (falls back to JSON for unknown shapes); shows `SteerForm` when `selected.host` is set.

- [ ] **Step 1: Write the failing test**

Create `dashboard/frontend/src/components/DetailPanel.test.jsx`:

```jsx
import { render, screen } from '@testing-library/react'
import { describe, it, expect, vi } from 'vitest'
import DetailPanel from './DetailPanel'

describe('DetailPanel', () => {
  it('renders organized fields for a tool_run', () => {
    render(<DetailPanel apex="x" onClose={() => {}}
      selected={{ id: 'e1', type: 'tool_run', host: 'a.x', data: { tool: 'nuclei', exit: 0, args: '-u https://a.x' } }} />)
    expect(screen.getByText('tool')).toBeInTheDocument()
    expect(screen.getByText('nuclei')).toBeInTheDocument()
    expect(screen.getByText('exit')).toBeInTheDocument()
  })

  it('falls back to JSON for unknown detail', () => {
    render(<DetailPanel apex="x" onClose={() => {}}
      selected={{ id: 'e9', type: 'mystery', host: null, data: { weird: 1 } }} />)
    expect(screen.getByText(/"weird": 1/)).toBeInTheDocument()
  })

  it('calls onClose', async () => {
    const onClose = vi.fn()
    render(<DetailPanel apex="x" onClose={onClose} selected={{ id: 'e1', type: 'decision', host: null, data: {} }} />)
    screen.getByText(/close/).click()
    expect(onClose).toHaveBeenCalled()
  })
})
```

- [ ] **Step 2: Run test to verify it fails**

Run: `npx vitest run src/components/DetailPanel.test.jsx`
Expected: FAIL (`Cannot find module './DetailPanel'`).

- [ ] **Step 3: Write minimal implementation**

Create `dashboard/frontend/src/components/DetailPanel.jsx`:

```jsx
import SteerForm from './SteerForm'
import { postDirective } from '../api'

// Preferred field order per type; anything not listed (or unknown type) falls
// back to a JSON dump so nothing is silently hidden.
const FIELD_ORDER = {
  tool_run: ['tool', 'args', 'exit', 'stdout'],
  tool_call: ['tool', 'name', 'args', 'result'],
  llm_call: ['model', 'phase', 'tokens'],
  reasoning: ['summary', 'next_action'],
  decision: ['summary', 'choice', 'reason'],
  consult: ['reason', 'advice'],
  finding: ['vuln_class', 'confirmed', 'severity', 'url'],
}

function fmt(v) {
  if (v === null || v === undefined) return '—'
  if (typeof v === 'object') return JSON.stringify(v)
  const s = String(v)
  return s.length > 280 ? s.slice(0, 280) + '…' : s
}

function Rows({ type, d }) {
  const keys = (FIELD_ORDER[type] || Object.keys(d)).filter((k) => d[k] !== undefined)
  if (!keys.length) {
    return <pre className="whitespace-pre-wrap text-slate-300 text-xs">{JSON.stringify(d, null, 2)}</pre>
  }
  return (
    <dl className="mt-2 space-y-1">
      {keys.map((k) => (
        <div key={k} className="grid grid-cols-[80px_1fr] gap-2 text-xs">
          <dt className="text-slate-500">{k}</dt>
          <dd className="text-slate-200 break-words">{fmt(d[k])}</dd>
        </div>
      ))}
    </dl>
  )
}

export default function DetailPanel({ selected, apex, onClose }) {
  if (!selected) return null
  const { type, host, data = {}, id } = selected
  return (
    <aside className="absolute top-0 right-0 h-full w-80 bg-slate-900/95 border-l border-slate-800 p-4 overflow-auto text-sm">
      <button onClick={onClose} className="text-cyan-400 text-xs mb-2">close ✕</button>
      <h3 className="font-semibold text-slate-200">{type}</h3>
      {host && <p className="text-slate-400">{host}</p>}
      <Rows type={type} d={data} />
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
git add dashboard/frontend/src/components/DetailPanel.jsx dashboard/frontend/src/components/DetailPanel.test.jsx
git commit -m "feat(dashboard): shared DetailPanel with organized fields"
```

---

### Task 5: Wire Map — sequence edges, hidden noise, DetailPanel

**Files:**
- Modify: `dashboard/frontend/src/components/MapView.jsx`
- Modify: `dashboard/frontend/src/graph/layout.js` (style `sequence` edges)
- Test: `dashboard/frontend/src/components/MapView.test.jsx` (create)

**Interfaces:**
- Consumes: `sequenceEdges` (Task 2), `DetailPanel` (Task 4), `NODE_STYLE` incl. `llm_call`/`tool_call` (Task 3).
- Produces: Map view with `hidden` seeded `{llm_call, tool_call}`, sequence edges added to the graph before layout, and the inline aside replaced by `DetailPanel`.

- [ ] **Step 1: Write the failing test**

Create `dashboard/frontend/src/components/MapView.test.jsx`:

```jsx
import { render, screen, waitFor } from '@testing-library/react'
import { describe, it, expect, vi, beforeEach } from 'vitest'

vi.mock('../api', () => ({
  fetchGraph: vi.fn().mockResolvedValue({
    nodes: [
      { id: 'host:a.x', type: 'host', host: 'a.x' },
      { id: 'e1', type: 'tool_run', host: 'a.x', ts: 't1', data: { tool: 'nuclei', exit: 0 } },
      { id: 'e2', type: 'llm_call', host: 'a.x', ts: 't2', data: {} },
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
  it('hides llm_call/tool_call by default (chip shows them as hidden)', async () => {
    render(<MapView apex="x" />)
    // a toggle chip exists for llm_call (proves it is a known, hideable type)
    await waitFor(() => expect(screen.getByRole('button', { name: 'llm_call' })).toBeInTheDocument())
  })
})
```

- [ ] **Step 2: Run test to verify it fails**

Run: `npx vitest run src/components/MapView.test.jsx`
Expected: FAIL (no `llm_call` chip until NODE_STYLE/Task 3 + this wiring land; or import error if DetailPanel not used yet).

- [ ] **Step 3: Write minimal implementation**

Replace `dashboard/frontend/src/components/MapView.jsx` with:

```jsx
import { useEffect, useMemo, useState } from 'react'
import ReactFlow, { Background, Controls, MiniMap } from 'reactflow'
import 'reactflow/dist/style.css'
import { fetchGraph, fetchTarget, openEventStream } from '../api'
import { applyEvent, filterInfraNodes, reduceRuntime, sequenceEdges, RUNTIME0 } from '../graph/patch'
import { layoutGraph } from '../graph/layout'
import NodeCard, { NODE_STYLE } from './nodes/NodeCard'
import MapStatusBar from './MapStatusBar'
import DetailPanel from './DetailPanel'

const nodeTypes = { card: NodeCard }
const TYPES = Object.keys(NODE_STYLE)
const HIDDEN_BY_DEFAULT = ['llm_call', 'tool_call']

export default function MapView({ apex }) {
  const [graph, setGraph] = useState({ nodes: [], edges: [] })
  const [runtime, setRuntime] = useState(RUNTIME0)
  const [mode, setMode] = useState('dag')
  const [hidden, setHidden] = useState(() => new Set(HIDDEN_BY_DEFAULT))
  const [selected, setSelected] = useState(null)

  useEffect(() => {
    setRuntime(RUNTIME0)
    fetchGraph(apex).then((g) => setGraph(filterInfraNodes(g)))
    fetchTarget(apex).then((t) =>
      setRuntime((r) => ({ ...r, status: t.status || r.status, phase: t.phase || r.phase }))
    ).catch(() => {})
    const ws = openEventStream(apex, (ev) => {
      setGraph((g) => applyEvent(g, ev))
      setRuntime((r) => reduceRuntime(r, ev))
    })
    return () => ws.close()
  }, [apex])

  const view = useMemo(() => {
    const nodes = graph.nodes
      .filter((n) => !hidden.has(n.type))
      .map((n) => (n.type === 'host' && n.host === runtime.activeHost ? { ...n, active: true } : n))
    const ids = new Set(nodes.map((n) => n.id))
    const edges = [...graph.edges, ...sequenceEdges(graph.nodes)]
      .filter((e) => ids.has(e.source) && ids.has(e.target))
    return layoutGraph({ nodes, edges }, mode)
  }, [graph, mode, hidden, runtime.activeHost])

  const toggle = (t) => setHidden((h) => {
    const next = new Set(h); next.has(t) ? next.delete(t) : next.add(t); return next
  })

  return (
    <div className="h-[70vh] w-full border border-slate-800 rounded-lg relative">
      <div className="absolute z-10 top-2 left-2 right-2 flex flex-wrap gap-2 items-center">
        <MapStatusBar runtime={runtime} />
        <span className="flex-1" />
        <button onClick={() => setMode(mode === 'dag' ? 'force' : 'dag')}
                className="text-xs px-2 py-1 bg-slate-800 rounded">
          {mode === 'dag' ? 'Force' : 'DAG'} layout
        </button>
        {TYPES.map((t) => (
          <button key={t} onClick={() => toggle(t)}
                  className={`text-xs px-2 py-1 rounded ${hidden.has(t) ? 'bg-slate-900 text-slate-600' : 'bg-slate-800 text-slate-300'}`}>
            {t}
          </button>
        ))}
      </div>
      <ReactFlow nodes={view.nodes} edges={view.edges} nodeTypes={nodeTypes}
                 onNodeClick={(_, n) => setSelected({ ...n.data, id: n.id })} fitView minZoom={0.1}>
        <Background color="#1e293b" gap={20} />
        <MiniMap pannable zoomable className="!bg-slate-900" />
        <Controls />
      </ReactFlow>
      <DetailPanel selected={selected} apex={apex} onClose={() => setSelected(null)} />
    </div>
  )
}
```

In `dashboard/frontend/src/graph/layout.js`, update the edge mapping so `sequence` edges are animated and sky-colored. Replace the `rfEdges` definition:

```javascript
  const EDGE_STROKE = { containment: '#334155', causal: '#7c3aed', sequence: '#0ea5e9' }
  const rfEdges = graph.edges.map((e) => ({
    id: e.id, source: e.source, target: e.target,
    animated: e.kind === 'causal' || e.kind === 'sequence',
    style: { stroke: EDGE_STROKE[e.kind] || '#334155' },
  }))
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `npx vitest run src/components/MapView.test.jsx src/graph/layout.test.js`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add dashboard/frontend/src/components/MapView.jsx dashboard/frontend/src/graph/layout.js dashboard/frontend/src/components/MapView.test.jsx
git commit -m "feat(map): chain sequence edges, hide noise by default, use DetailPanel"
```

---

### Task 6: `flow/model.js` — buildFlowModel (compressed-time swimlanes)

**Files:**
- Create: `dashboard/frontend/src/flow/model.js`
- Test: `dashboard/frontend/src/flow/model.test.js`

**Interfaces:**
- Produces: `buildFlowModel(events, { gapClampSec = 5, pxPerSec = 8 } = {})` →
  `{ lanes: [{ key, label, points, active }], phases: [{ phase, x0, x1 }], width, activeHost }`
  - `points`: `[{ id, type, x, laneKey, host, phase, ts, detail }]` — work events only (infra excluded).
  - lane `key` is `'GLOBAL'` for host-less events, else the host; ordered GLOBAL first then by first appearance.

- [ ] **Step 1: Write the failing test**

Create `dashboard/frontend/src/flow/model.test.js`:

```javascript
import { describe, it, expect } from 'vitest'
import { buildFlowModel } from './model'

const T = (s) => `2026-06-30T00:00:${String(s).padStart(2, '0')}Z`
const EV = [
  { id: 'e0', ts: T(0), host: null, phase: 'recon', type: 'phase_change', detail: {} },
  { id: 'e1', ts: T(1), host: null, phase: 'recon', type: 'tool_run', detail: { tool: 'subfinder' } },
  { id: 'e2', ts: T(2), host: 'a.x', phase: 'hunt', type: 'phase_change', detail: {} },
  { id: 'e3', ts: T(3), host: 'a.x', phase: 'hunt', type: 'tool_run', detail: { tool: 'httpx', exit: 0 } },
  { id: 'e4', ts: T(40), host: 'a.x', phase: 'hunt', type: 'heartbeat', detail: {} }, // 37s gap -> clamped
  { id: 'e5', ts: T(41), host: 'a.x', phase: 'hunt', type: 'decision', detail: { summary: 'skip' } },
]

describe('buildFlowModel', () => {
  it('splits a GLOBAL lane plus one lane per host, in appearance order', () => {
    const m = buildFlowModel(EV)
    expect(m.lanes.map((l) => l.key)).toEqual(['GLOBAL', 'a.x'])
  })

  it('excludes infra (phase_change/heartbeat) from points', () => {
    const m = buildFlowModel(EV)
    const allTypes = m.lanes.flatMap((l) => l.points.map((p) => p.type))
    expect(allTypes).not.toContain('phase_change')
    expect(allTypes).not.toContain('heartbeat')
    expect(allTypes).toEqual(expect.arrayContaining(['tool_run', 'decision']))
  })

  it('clamps idle gaps (37s gap costs the same as the clamp)', () => {
    const m = buildFlowModel(EV, { gapClampSec: 5, pxPerSec: 8 })
    const x = {}
    m.lanes.flatMap((l) => l.points).forEach((p) => { x[p.id] = p.x })
    // e3 (t3) -> e5 (t41): the e4 step (t3->t40=37s) clamps to 5s, e40->41=1s
    // so x(e5)-x(e3) = (5 + 1) * 8 = 48, not (37+1)*8
    expect(x.e5 - x.e3).toBe(48)
  })

  it('derives phase bands and active host from the last heartbeat', () => {
    const m = buildFlowModel(EV)
    expect(m.phases.map((p) => p.phase)).toEqual(['recon', 'hunt'])
    expect(m.activeHost).toBe('a.x')
    expect(m.lanes.find((l) => l.key === 'a.x').active).toBe(true)
  })

  it('returns an empty model for no events', () => {
    expect(buildFlowModel([])).toEqual({ lanes: [], phases: [], width: 0, activeHost: null })
  })
})
```

- [ ] **Step 2: Run test to verify it fails**

Run: `npx vitest run src/flow/model.test.js`
Expected: FAIL (`Cannot find module './model'`).

- [ ] **Step 3: Write minimal implementation**

Create `dashboard/frontend/src/flow/model.js`:

```javascript
const INFRA = new Set(['session_start', 'session_end', 'phase_change', 'heartbeat'])

const secs = (ts) => {
  const ms = Date.parse(ts)
  return Number.isNaN(ms) ? null : ms / 1000
}

// Compressed-time swimlane model. Pure: (events, opts) -> render-ready shape.
// Idle gaps between consecutive events are clamped so 180 heartbeats and bursty
// tool_calls don't blow up the X axis; order is preserved.
export function buildFlowModel(events, { gapClampSec = 5, pxPerSec = 8 } = {}) {
  const sorted = [...(events || [])]
    .filter((e) => e && e.ts)
    .sort((a, b) => (a.ts > b.ts ? 1 : a.ts < b.ts ? -1 : 0))
  if (!sorted.length) return { lanes: [], phases: [], width: 0, activeHost: null }

  // X position per event id (compressed time over ALL events incl. infra).
  const xById = new Map()
  let x = 0
  let prev = null
  for (const e of sorted) {
    const t = secs(e.ts)
    if (prev !== null && t !== null) {
      x += Math.min(Math.max(0, t - prev), gapClampSec) * pxPerSec
    } else if (prev !== null) {
      x += gapClampSec * pxPerSec // unparseable ts -> uniform step
    }
    if (t !== null) prev = t
    xById.set(e.id, x)
  }
  const width = x + 40

  // Lanes: GLOBAL first, then hosts in first-appearance order.
  const laneOrder = ['GLOBAL']
  const laneMap = new Map([['GLOBAL', []]])
  for (const e of sorted) {
    if (INFRA.has(e.type)) continue
    const key = e.host || 'GLOBAL'
    if (!laneMap.has(key)) { laneMap.set(key, []); laneOrder.push(key) }
    laneMap.get(key).push({
      id: e.id, type: e.type, x: xById.get(e.id), laneKey: key,
      host: e.host || null, phase: e.phase || null, ts: e.ts, detail: e.detail || {},
    })
  }

  // Active host = host of the last heartbeat (fallback: last work event's host).
  let activeHost = null
  for (let i = sorted.length - 1; i >= 0; i--) {
    if (sorted[i].type === 'heartbeat' && sorted[i].host) { activeHost = sorted[i].host; break }
  }

  const lanes = laneOrder.map((key) => ({
    key,
    label: key === 'GLOBAL' ? 'global' : key,
    points: laneMap.get(key),
    active: key !== 'GLOBAL' && key === activeHost,
  }))

  // Phase bands from global phase_change events.
  const changes = sorted.filter((e) => e.type === 'phase_change')
  const phases = changes.map((e, i) => ({
    phase: e.phase,
    x0: xById.get(e.id),
    x1: i + 1 < changes.length ? xById.get(changes[i + 1].id) : width,
  }))

  return { lanes, phases, width, activeHost }
}
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `npx vitest run src/flow/model.test.js`
Expected: PASS (all 5).

- [ ] **Step 5: Commit**

```bash
git add dashboard/frontend/src/flow/model.js dashboard/frontend/src/flow/model.test.js
git commit -m "feat(flow): buildFlowModel — compressed-time per-host swimlanes"
```

---

### Task 7: `FlowView.jsx` — SVG swimlane render

**Files:**
- Create: `dashboard/frontend/src/components/FlowView.jsx`
- Test: `dashboard/frontend/src/components/FlowView.test.jsx`

**Interfaces:**
- Consumes: `buildFlowModel` (Task 6), `DetailPanel` (Task 4), `semanticLabel` (Task 3).
- Produces: `<FlowView events={events} apex={apex} />` — SVG with phase bands, per-lane baselines, work-event points (glyph by type), active-lane pulse, hover tooltip, click → DetailPanel.

- [ ] **Step 1: Write the failing test**

Create `dashboard/frontend/src/components/FlowView.test.jsx`:

```jsx
import { render, screen, fireEvent } from '@testing-library/react'
import { describe, it, expect } from 'vitest'
import FlowView from './FlowView'

const T = (s) => `2026-06-30T00:00:${String(s).padStart(2, '0')}Z`
const EV = [
  { id: 'e1', ts: T(1), host: null, phase: 'recon', type: 'tool_run', detail: { tool: 'subfinder' } },
  { id: 'e2', ts: T(2), host: 'a.x', phase: 'hunt', type: 'tool_run', detail: { tool: 'httpx', exit: 0 } },
  { id: 'e3', ts: T(3), host: 'a.x', phase: 'hunt', type: 'heartbeat', detail: {} },
  { id: 'e4', ts: T(4), host: 'a.x', phase: 'hunt', type: 'decision', detail: { summary: 'skip' } },
]

describe('FlowView', () => {
  it('renders a lane label per lane and a point per work event', () => {
    render(<FlowView apex="x" events={EV} />)
    expect(screen.getByText('global')).toBeInTheDocument()
    expect(screen.getByText('a.x')).toBeInTheDocument()
    // 3 work events (e1,e2,e4); heartbeat excluded
    expect(screen.getAllByTestId('flow-point')).toHaveLength(3)
  })

  it('opens the detail panel when a point is clicked', () => {
    render(<FlowView apex="x" events={EV} />)
    fireEvent.click(screen.getAllByTestId('flow-point')[0])
    expect(screen.getByText(/close/)).toBeInTheDocument()
  })

  it('shows an empty state with no work events', () => {
    render(<FlowView apex="x" events={[]} />)
    expect(screen.getByText(/waiting for activity/i)).toBeInTheDocument()
  })
})
```

- [ ] **Step 2: Run test to verify it fails**

Run: `npx vitest run src/components/FlowView.test.jsx`
Expected: FAIL (`Cannot find module './FlowView'`).

- [ ] **Step 3: Write minimal implementation**

Create `dashboard/frontend/src/components/FlowView.jsx`:

```jsx
import { useMemo, useState } from 'react'
import { buildFlowModel } from '../flow/model'
import { semanticLabel } from './nodes/NodeCard'
import DetailPanel from './DetailPanel'

const LANE_H = 56
const TOP = 28
const LEFT = 120

// glyph: {shape, r, fill} per type. heartbeat never reaches here.
const GLYPH = {
  tool_run:  { fill: '#38bdf8', r: 4 },
  tool_call: { fill: '#0369a1', r: 1.6 },
  llm_call:  { fill: '#7c3aed', r: 3 },
  reasoning: { fill: '#a78bfa', r: 3 },
  consult:   { fill: '#f59e0b', r: 4 },
  decision:  { fill: '#22d3ee', r: 4 },
  finding:   { fill: '#10b981', r: 4 },
  loop_detected: { fill: '#ef4444', r: 4 },
  limit_hit: { fill: '#ef4444', r: 4 },
  directive_consumed: { fill: '#e879f9', r: 3 },
}

export default function FlowView({ apex, events }) {
  const [selected, setSelected] = useState(null)
  const [hover, setHover] = useState(null)
  const model = useMemo(() => buildFlowModel(events), [events])

  const hasPoints = model.lanes.some((l) => l.points.length)
  if (!hasPoints) {
    return <div className="h-[70vh] w-full border border-slate-800 rounded-lg flex items-center justify-center text-slate-500">waiting for activity…</div>
  }

  const height = TOP + model.lanes.length * LANE_H + 16
  const width = LEFT + model.width

  return (
    <div className="h-[70vh] w-full border border-slate-800 rounded-lg relative overflow-auto">
      <svg width={width} height={height} className="block">
        {/* phase bands */}
        {model.phases.map((p, i) => (
          <g key={i}>
            <rect x={LEFT + p.x0} y={TOP} width={Math.max(1, p.x1 - p.x0)} height={height - TOP}
                  fill={i % 2 ? '#0f172a' : '#111c30'} opacity="0.6" />
            <text x={LEFT + p.x0 + 4} y={16} className="fill-slate-500" fontSize="10">{p.phase}</text>
          </g>
        ))}
        {/* lanes */}
        {model.lanes.map((lane, li) => {
          const y = TOP + li * LANE_H + LANE_H / 2
          return (
            <g key={lane.key}>
              <line x1={LEFT} y1={y} x2={width} y2={y} stroke="#1e293b" strokeWidth="1" />
              <text x={8} y={y + 4} fontSize="11"
                    className={lane.active ? 'fill-cyan-300 animate-pulse' : 'fill-slate-400'}>
                {lane.label}
              </text>
              {lane.points.map((pt) => {
                const g = GLYPH[pt.type] || { fill: '#64748b', r: 3 }
                return (
                  <circle key={pt.id} data-testid="flow-point"
                          cx={LEFT + pt.x} cy={y} r={g.r} fill={g.fill}
                          className="cursor-pointer"
                          onMouseEnter={() => setHover({ pt, x: LEFT + pt.x, y })}
                          onMouseLeave={() => setHover(null)}
                          onClick={() => setSelected({ id: pt.id, type: pt.type, host: pt.host, data: pt.detail })} />
                )
              })}
            </g>
          )
        })}
      </svg>
      {hover && (
        <div className="absolute pointer-events-none bg-slate-800 text-slate-100 text-xs rounded px-2 py-1 border border-slate-700"
             style={{ left: hover.x + 8, top: hover.y + 8 }}>
          {semanticLabel(hover.pt.type, hover.pt.host, hover.pt.detail)}
          <span className="text-slate-500"> · {hover.pt.ts}</span>
        </div>
      )}
      <DetailPanel selected={selected} apex={apex} onClose={() => setSelected(null)} />
    </div>
  )
}
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `npx vitest run src/components/FlowView.test.jsx`
Expected: PASS (all 3).

- [ ] **Step 5: Commit**

```bash
git add dashboard/frontend/src/components/FlowView.jsx dashboard/frontend/src/components/FlowView.test.jsx
git commit -m "feat(flow): SVG swimlane FlowView with phase bands + pulse + tooltip"
```

---

### Task 8: Wire tabs — add Flow, relabel Timeline → Logs

**Files:**
- Modify: `dashboard/frontend/src/screens/TargetDetail.jsx`
- Test: `dashboard/frontend/src/screens/TargetDetail.test.jsx` (create)

**Interfaces:**
- Consumes: `FlowView` (Task 7), existing `Timeline`, `MapView`.
- Produces: tab list `['Hosts', 'Map', 'Flow', 'Logs', 'Findings']`; `Flow`→`FlowView`, `Logs`→`Timeline`.

- [ ] **Step 1: Write the failing test**

Create `dashboard/frontend/src/screens/TargetDetail.test.jsx`:

```jsx
import { render, screen, waitFor, fireEvent } from '@testing-library/react'
import { describe, it, expect, vi, beforeEach } from 'vitest'

vi.mock('../api', () => ({
  fetchTarget: vi.fn().mockResolvedValue({ name: 'x', status: 'running', subdomains: [] }),
  fetchEvents: vi.fn().mockResolvedValue([]),
  openEventStream: vi.fn(() => ({ close() {} })),
  fetchGraph: vi.fn().mockResolvedValue({ nodes: [], edges: [] }),
  postDirective: vi.fn(),
}))

import TargetDetail from './TargetDetail'

describe('TargetDetail tabs', () => {
  beforeEach(() => vi.clearAllMocks())
  it('shows Flow and Logs tabs (not Timeline)', async () => {
    render(<TargetDetail apex="x" onBack={() => {}} />)
    await waitFor(() => expect(screen.getByText('Flow')).toBeInTheDocument())
    expect(screen.getByText('Logs')).toBeInTheDocument()
    expect(screen.queryByText('Timeline')).toBeNull()
  })

  it('renders the Flow empty state when Flow is selected', async () => {
    render(<TargetDetail apex="x" onBack={() => {}} />)
    await waitFor(() => screen.getByText('Flow'))
    fireEvent.click(screen.getByText('Flow'))
    expect(screen.getByText(/waiting for activity/i)).toBeInTheDocument()
  })
})
```

- [ ] **Step 2: Run test to verify it fails**

Run: `npx vitest run src/screens/TargetDetail.test.jsx`
Expected: FAIL (`Timeline` tab still present; no `Flow`).

- [ ] **Step 3: Write minimal implementation**

In `dashboard/frontend/src/screens/TargetDetail.jsx`: add the import and update the tabs + render switch.

Add import near the other component imports:

```jsx
import FlowView from '../components/FlowView'
```

Replace the `<Tabs ... />` line and the tab render block:

```jsx
      <Tabs tabs={['Hosts', 'Map', 'Flow', 'Logs', 'Findings']} active={tab} onChange={setTab} />
      {tab === 'Hosts' && <HostsTable subdomains={target.subdomains || []} />}
      {tab === 'Map' && <MapView apex={apex} />}
      {tab === 'Flow' && <FlowView apex={apex} events={events} />}
      {tab === 'Logs' && <Timeline events={events} />}
      {tab === 'Findings' && <Findings subdomains={target.subdomains || []} />}
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `npx vitest run src/screens/TargetDetail.test.jsx`
Expected: PASS.

- [ ] **Step 5: Run the full frontend + graph suites**

Run (from `dashboard/frontend/`): `npx vitest run`
Expected: PASS (all).
Run (from repo root `amaterasu/`): `python3 -m pytest agent/tests/test_graph.py -q`
Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add dashboard/frontend/src/screens/TargetDetail.jsx dashboard/frontend/src/screens/TargetDetail.test.jsx
git commit -m "feat(dashboard): add Flow tab, relabel Timeline -> Logs"
```

---

## Self-Review

**Spec coverage:**
- Flow tab (dense swimlane, compressed time, SVG) → Tasks 6, 7. ✓
- Timeline → Logs relabel → Task 8. ✓
- Map: sequential chain → Tasks 1, 2, 5. ✓ Semantic titles → Task 3. ✓ Expand/organized detail → Task 4. ✓ Hide noise → Tasks 3, 5. ✓
- `ts` on nodes (only backend change) → Task 1. ✓
- Phase bands, activeHost, heartbeat-excluded-from-points → Task 6. ✓
- Pulse on active lane → Task 7; active host node pulse already in NodeCard (Task 3). ✓
- DetailPanel shared by Map + Flow → Tasks 4, 5, 7. ✓

**Placeholder scan:** No TBD/TODO; every code step has full code. ✓

**Type consistency:**
- `sequenceEdges(nodes)` returns `{id,source,target,kind:'sequence'}` — consumed in Task 5 (`layout.js` styles `sequence`; MapView appends to edges). ✓
- `buildFlowModel` return shape `{lanes,phases,width,activeHost}` with `points:[{id,type,x,laneKey,host,phase,ts,detail}]` — consumed in Task 7 (`lane.points`, `pt.x/type/host/detail/ts`, `model.phases[].{phase,x0,x1}`, `lane.active/label/key`). ✓
- `semanticLabel(type, host, d)` exported from NodeCard (Task 3), imported by FlowView (Task 7). ✓
- `DetailPanel` props `{selected:{id,type,host,data}, apex, onClose}` — produced Task 4, consumed Tasks 5 & 7 with matching shape. ✓
- `NODE_STYLE` keys `llm_call`/`tool_call` added Task 3, relied on by Task 5 `HIDDEN_BY_DEFAULT` + `TYPES`. ✓
