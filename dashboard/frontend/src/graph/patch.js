export function eventToNode(ev) {
  return { id: ev.id, type: ev.type, host: ev.host ?? null, data: ev.detail || {} }
}

export function eventToEdges(ev, existingIds) {
  const edges = []
  if (ev.host) {
    const hid = `host:${ev.host}`
    edges.push({ id: `${hid}->${ev.id}`, source: hid, target: ev.id, kind: 'containment' })
  }
  if (ev.parent && existingIds.has(ev.parent)) {
    edges.push({ id: `${ev.parent}->${ev.id}`, source: ev.parent, target: ev.id, kind: 'causal' })
  }
  return edges
}

export function applyEvent(graph, ev) {
  if (!ev || !ev.id) return graph
  const ids = new Set(graph.nodes.map((n) => n.id))
  if (ids.has(ev.id)) return graph                 // idempotent
  const node = eventToNode(ev)
  const edgeIds = new Set(graph.edges.map((e) => e.id))
  const newEdges = eventToEdges(ev, new Set([...ids, ev.id])).filter((e) => !edgeIds.has(e.id))
  return { nodes: [...graph.nodes, node], edges: [...graph.edges, ...newEdges] }
}
