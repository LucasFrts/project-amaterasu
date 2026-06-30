import { describe, it, expect } from 'vitest'
import { applyEvent } from './patch'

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
})
