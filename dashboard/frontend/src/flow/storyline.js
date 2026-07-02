// Pure: events -> a sparse, horizontal "storyline" of milestone cards.
// A shared spine (recon -> domains listed) forks into one lane (raia) per host;
// each lane starts with a domain card and flows through one card per phase, with
// tool/llm/reasoning noise collapsed into the enclosing phase card.
const INFRA = new Set(['session_start', 'session_end', 'heartbeat'])
const ROLLUP = new Set(['tool_run', 'tool_call', 'llm_call', 'reasoning', 'triage_batch'])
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

  // ---- Host hierarchy (apex domains vs their subdomains) ----
  // A host's parent is the longest other host that is a dot-boundary suffix of it;
  // hosts with no such parent are roots. This lets a subdomain hang off its parent
  // domain's recon card instead of sitting as a sibling in a flat chain.
  const parentOf = (h) => {
    let best = null
    for (const o of hostOrder) {
      if (o !== h && h.endsWith('.' + o) && (!best || o.length > best.length)) best = o
    }
    return best
  }
  const parent = new Map(hostOrder.map((h) => [h, parentOf(h)]))
  const depthCache = new Map()
  const depthOf = (h) => {
    if (depthCache.has(h)) return depthCache.get(h)
    const p = parent.get(h)
    const d = p ? depthOf(p) + 1 : 0
    depthCache.set(h, d)
    return d
  }
  const children = new Map(hostOrder.map((h) => [h, []]))
  const roots = []
  for (const h of hostOrder) {
    const p = parent.get(h)
    if (p && children.has(p)) children.get(p).push(h)
    else roots.push(h)
  }
  // DFS so each root is immediately followed by its descendants (discovery order).
  const ordered = []
  const visit = (h) => { ordered.push(h); for (const c of children.get(h)) visit(c) }
  roots.forEach(visit)

  // ---- Spine (global / host-less) ----
  const spine = []
  spine.push({ id: 's:recon', type: 'recon', host: null, phase: 'recon',
    label: 'Recon iniciado', actions: 0, subEvents: [], detail: {} })
  spine.push({ id: 's:domains', type: 'domains', host: null, phase: 'recon',
    label: `${hostOrder.length} domínios listados`, actions: 0, subEvents: [], detail: { hosts: hostOrder } })

  // ---- Lanes (per host, depth-tagged, parent-before-child order) ----
  const lanes = ordered.map((host) => ({ host, depth: depthOf(host), cards: [] }))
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
  // Root domains cascade off the Domains card (single clean spine); each subdomain
  // branches from its parent domain's recon card, so the tree reads
  //   Domains -> domain -> Recon -> sub.domain -> Fingerprint.
  const domainsId = 's:domains'
  const anchorOf = (host) => {
    const lane = laneByHost.get(host)
    if (!lane || !lane.cards.length) return null
    const recon = lane.cards.find((c) => c.type === 'phase' && c.phase === 'recon')
    const anyPhase = lane.cards.find((c) => c.type === 'phase')
    return (recon || anyPhase || lane.cards[0]).id
  }
  let prevRoot = domainsId
  for (const lane of lanes) {
    if (!lane.cards.length) continue
    const head = lane.cards[0]
    const p = parent.get(lane.host)
    if (p && laneByHost.has(p)) {
      const src = anchorOf(p)
      edges.push({ id: `${src}->${head.id}`, source: src, target: head.id, kind: 'fork' })
    } else {
      const kind = prevRoot === domainsId ? 'fork' : 'sequence'
      edges.push({ id: `${prevRoot}~>${head.id}`, source: prevRoot, target: head.id, kind })
      prevRoot = head.id
    }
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
