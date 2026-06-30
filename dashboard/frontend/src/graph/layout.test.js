import { describe, it, expect } from 'vitest'
import { layoutGraph } from './layout'

describe('layoutGraph', () => {
  const g = {
    nodes: [{ id: 'target:x', type: 'target' }, { id: 'host:a.x', type: 'host' }],
    edges: [{ id: 'e', source: 'target:x', target: 'host:a.x', kind: 'containment' }],
  }

  it('assigns x/y positions to every node in dag mode', () => {
    const out = layoutGraph(g, 'dag')
    for (const n of out.nodes) {
      expect(n.position).toBeDefined()
      expect(typeof n.position.x).toBe('number')
      expect(typeof n.position.y).toBe('number')
    }
  })

  it('assigns x/y positions to every node in force mode', () => {
    const out = layoutGraph(g, 'force')
    for (const n of out.nodes) {
      expect(typeof n.position.x).toBe('number')
      expect(typeof n.position.y).toBe('number')
    }
  })
})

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
