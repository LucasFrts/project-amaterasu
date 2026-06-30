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
