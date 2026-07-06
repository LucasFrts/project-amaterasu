// Infra/status events drive the Map's status bar + host pulse, NOT standalone
// cards. They never become graph nodes (heartbeats alone would pile up one card
// every 15s). Everything else is real work and renders as a card.
export const INFRA_TYPES = new Set(['session_start', 'session_end', 'phase_change', 'heartbeat'])

export const RUNTIME0 = { status: 'idle', phase: 'init', activeHost: null, beat: 0,
                          hunted: 0, total: 0, unhunted: 0 }

export function eventToNode(ev) {
  return { id: ev.id, type: ev.type, host: ev.host ?? null, ts: ev.ts ?? null, phase: ev.phase ?? null, data: ev.detail || {} }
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

// The initial /graph payload still contains infra nodes (build_graph is the
// backend's single source of truth and unchanged). Drop them — and any edge
// that would now dangle — before rendering.
export function filterInfraNodes(graph) {
  if (!graph || !graph.nodes) return { nodes: [], edges: [] }
  const nodes = graph.nodes.filter((n) => !INFRA_TYPES.has(n.type))
  const ids = new Set(nodes.map((n) => n.id))
  const edges = (graph.edges || []).filter((e) => ids.has(e.source) && ids.has(e.target))
  return { nodes, edges }
}

// Fold one event into the live runtime snapshot powering the status bar + the
// pulsing "active host" dot. Pure: (runtime, event) -> runtime.
export function reduceRuntime(runtime = RUNTIME0, ev) {
  if (!ev || !ev.type) return runtime
  switch (ev.type) {
    case 'session_start':
      return { ...runtime, status: 'running' }
    case 'session_end': {
      const reason = (ev.detail && ev.detail.reason) || ''
      return { ...runtime, status: reason === 'done' ? 'done' : 'idle', activeHost: null }
    }
    case 'limit_hit':
      return { ...runtime, status: 'token-exhausted' }
    case 'phase_change':
      return { ...runtime, phase: ev.phase || runtime.phase, activeHost: ev.host ?? runtime.activeHost }
    case 'heartbeat':
      return {
        ...runtime,
        status: runtime.status === 'idle' ? 'running' : runtime.status,
        phase: ev.phase || runtime.phase,
        activeHost: ev.host ?? runtime.activeHost,
        beat: runtime.beat + 1,   // bump -> the active host's dot re-pulses
      }
    default:
      // any work event tells us which host is being worked right now
      return ev.host ? { ...runtime, activeHost: ev.host } : runtime
  }
}
