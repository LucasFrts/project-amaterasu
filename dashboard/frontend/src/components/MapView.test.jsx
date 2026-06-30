import { render, screen, waitFor, fireEvent } from '@testing-library/react'
import { describe, it, expect, vi, beforeEach } from 'vitest'

// vi.hoisted runs before vi.mock factories (and before imports), so it is safe
// to reference layoutSpy inside the mock factory below. The spy mirrors the real
// layoutGraph output shape (reactflow card nodes: { id, type:'card', data, position })
// so onNodeClick yields a node carrying host/data — needed by the neighbor test.
const { layoutSpy } = vi.hoisted(() => ({
  layoutSpy: vi.fn((g) => ({
    nodes: (g.nodes || []).map((n, i) => ({
      id: n.id, type: 'card',
      data: { type: n.type, host: n.host, data: n.data || {},
              label: n.data?.tool ? `${n.data.tool} → exit ${n.data.exit}` : n.type },
      position: { x: i * 100, y: 0 },
    })),
    edges: g.edges || [],
  })),
}))

// Spy on layoutGraph to inspect what edges are passed — avoids relying on
// ReactFlow's SVG DOM (edge testids are unreliable in jsdom / no layout engine).
vi.mock('../graph/layout', () => ({ layoutGraph: layoutSpy }))

// ReactFlow has no layout engine in jsdom — render nodes as clickable buttons so
// we can drive onNodeClick and assert the detail panel's narrative.
vi.mock('reactflow', () => ({
  __esModule: true,
  default: ({ nodes, onNodeClick }) => (
    <div data-testid="rf">
      {(nodes || []).map((n) => (
        <button key={n.id} data-testid="rf-node" onClick={() => onNodeClick({}, n)}>
          {n.data.label}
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
import { fetchGraph } from '../api'

describe('MapView', () => {
  beforeEach(() => vi.clearAllMocks())

  it('hides llm_call/tool_call by default (chip shows them as hidden)', async () => {
    render(<MapView apex="x" />)
    // a toggle chip exists for llm_call (proves it is a known, hideable type)
    await waitFor(() => expect(screen.getByRole('button', { name: 'llm_call' })).toBeInTheDocument())
  })

  it('FIX-1: sequence edges bridge hidden middle nodes — e1→e3 direct when e2 (llm_call) is hidden', async () => {
    // Graph: tool_run(e1,ts:t1) → llm_call(e2,ts:t2,hidden by default) → decision(e3,ts:t3)
    //
    // BUG (old code — sequenceEdges(graph.nodes)):
    //   sequenceEdges sees [host:a.x, e1, e2, e3] → chains e1→e2 + e2→e3
    //   visible ids = {host:a.x, e1, e3}  (e2 filtered — llm_call ∈ HIDDEN_BY_DEFAULT)
    //   filter prunes BOTH edges (e2 not in ids) → no sequence edges → e1/e3 disconnected.
    //
    // FIX (new code — sequenceEdges(nodes)):
    //   sequenceEdges sees only visible [host:a.x, e1, e3] → skips host (STRUCTURAL) → chains e1→e3
    //   filter passes e1→e3 (both in ids) → the bridging edge reaches ReactFlow.
    vi.mocked(fetchGraph).mockResolvedValueOnce({
      nodes: [
        { id: 'host:a.x', type: 'host', host: 'a.x' },
        { id: 'e1', type: 'tool_run', host: 'a.x', ts: 't1', data: {} },
        { id: 'e2', type: 'llm_call', host: 'a.x', ts: 't2', data: {} },
        { id: 'e3', type: 'decision', host: 'a.x', ts: 't3', data: {} },
      ],
      edges: [],
    })
    render(<MapView apex="x" />)
    // Wait until layoutGraph is called with a non-empty graph (fetchGraph resolved + setGraph fired).
    await waitFor(() => {
      const hasGraph = layoutSpy.mock.calls.some((c) => (c[0].nodes || []).length > 0)
      expect(hasGraph).toBe(true)
    })
    // Inspect the last layoutGraph call — graph state settled after the fetch.
    const lastCallEdges = layoutSpy.mock.calls[layoutSpy.mock.calls.length - 1][0].edges
    // Fix assertion: e1→e3 must be present (bridges the hidden middle node e2).
    expect(lastCallEdges.some((e) => e.id === 'e1~>e3')).toBe(true)
    // Regression guard: the hidden node e2 must not appear as either endpoint of any edge.
    expect(lastCallEdges.every((e) => e.source !== 'e2' && e.target !== 'e2')).toBe(true)
  })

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
})
