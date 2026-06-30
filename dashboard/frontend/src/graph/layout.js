import dagre from 'dagre'

const W = 230, H = 70

export function layoutGraph(graph, mode = 'dag') {
  const rfNodes = graph.nodes.map((n) => ({
    id: n.id, type: 'card', data: n,
    position: { x: 0, y: 0 }, width: W, height: H,
  }))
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

  if (mode === 'force') {
    // Simple deterministic radial spread (no physics dep): host index drives angle.
    const hosts = graph.nodes.filter((n) => n.type === 'host')
    const hostAngle = new Map(hosts.map((h, i) => [h.id, (i / Math.max(hosts.length, 1)) * 2 * Math.PI]))
    rfNodes.forEach((n, i) => {
      const a = hostAngle.get(n.id) ?? (i * 0.7)
      const r = n.data.type === 'target' ? 0 : n.data.type === 'host' ? 300 : 520
      n.position = { x: 600 + r * Math.cos(a), y: 400 + r * Math.sin(a) }
    })
    return { nodes: rfNodes, edges: rfEdges }
  }

  const g = new dagre.graphlib.Graph().setGraph({ rankdir: 'TB', nodesep: 40, ranksep: 70 })
  g.setDefaultEdgeLabel(() => ({}))
  rfNodes.forEach((n) => g.setNode(n.id, { width: W, height: H }))
  rfEdges.forEach((e) => g.setEdge(e.source, e.target))
  dagre.layout(g)
  rfNodes.forEach((n) => {
    const p = g.node(n.id)
    n.position = { x: p.x - W / 2, y: p.y - H / 2 }
  })
  return { nodes: rfNodes, edges: rfEdges }
}
