import { describe, it, expect } from 'vitest'
import { applyEvent, filterInfraNodes, reduceRuntime, RUNTIME0, eventToNode, sequenceEdges } from './patch'

const base = { nodes: [{ id: 'host:a.x', type: 'host' }], edges: [] }

describe('applyEvent', () => {
  it('adds an event node + containment + causal edge', () => {
    let g = applyEvent(base, { id: 'e1', parent: null, host: 'a.x', type: 'reasoning', detail: { summary: 'why' } })
    g = applyEvent(g, { id: 'e2', parent: 'e1', host: 'a.x', type: 'finding', detail: { vuln_class: 'xss' } })
    expect(g.nodes.map((n) => n.id)).toContain('e2')
    expect(g.edges).toEqual(expect.arrayContaining([
      expect.objectContaining({ source: 'host:a.x', target: 'e1', kind: 'containment' }),
      expect.objectContaining({ source: 'e1', target: 'e2', kind: 'causal' }),
    ]))
  })

  it('is idempotent on duplicate id', () => {
    const ev = { id: 'e1', parent: null, host: 'a.x', type: 'reasoning', detail: {} }
    const once = applyEvent(base, ev)
    const twice = applyEvent(once, ev)
    expect(twice.nodes.filter((n) => n.id === 'e1')).toHaveLength(1)
  })

  it('never turns infra events into nodes', () => {
    for (const type of ['session_start', 'session_end', 'phase_change', 'heartbeat']) {
      const g = applyEvent(base, { id: `x-${type}`, host: 'a.x', type, detail: {} })
      expect(g).toBe(base)                       // unchanged reference -> no node added
    }
  })
})

describe('filterInfraNodes', () => {
  it('drops infra nodes and any edge that would dangle', () => {
    const g = {
      nodes: [
        { id: 'host:a.x', type: 'host' },
        { id: 'e0', type: 'session_start' },
        { id: 'e1', type: 'phase_change' },
        { id: 'e2', type: 'tool_run' },
      ],
      edges: [
        { id: 'host:a.x->e2', source: 'host:a.x', target: 'e2' },
        { id: 'host:a.x->e1', source: 'host:a.x', target: 'e1' },  // -> dropped (e1 gone)
      ],
    }
    const out = filterInfraNodes(g)
    expect(out.nodes.map((n) => n.id)).toEqual(['host:a.x', 'e2'])
    expect(out.edges.map((e) => e.id)).toEqual(['host:a.x->e2'])
  })

  it('tolerates an empty/undefined graph', () => {
    expect(filterInfraNodes(undefined)).toEqual({ nodes: [], edges: [] })
  })
})

describe('reduceRuntime', () => {
  it('session_start -> running, session_end(done) -> done', () => {
    const r = reduceRuntime(RUNTIME0, { type: 'session_start' })
    expect(r.status).toBe('running')
    expect(reduceRuntime(r, { type: 'session_end', detail: { reason: 'done' } }).status).toBe('done')
  })

  it('phase_change updates phase + active host', () => {
    const r = reduceRuntime(RUNTIME0, { type: 'phase_change', phase: 'fingerprint', host: 'a.x' })
    expect(r).toMatchObject({ phase: 'fingerprint', activeHost: 'a.x' })
  })

  it('heartbeat bumps beat, sets active host, and wakes an idle run to running', () => {
    const r = reduceRuntime(RUNTIME0, { type: 'heartbeat', phase: 'hunt', host: 'b.x' })
    expect(r).toMatchObject({ status: 'running', phase: 'hunt', activeHost: 'b.x', beat: 1 })
    expect(reduceRuntime(r, { type: 'heartbeat', phase: 'hunt', host: 'b.x' }).beat).toBe(2)
  })

  it('a work event with a host marks it active', () => {
    expect(reduceRuntime(RUNTIME0, { type: 'tool_run', host: 'c.x', detail: {} }).activeHost).toBe('c.x')
  })

  it('limit_hit -> token-exhausted', () => {
    expect(reduceRuntime(RUNTIME0, { type: 'limit_hit' }).status).toBe('token-exhausted')
  })
})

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
