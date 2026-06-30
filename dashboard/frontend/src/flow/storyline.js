// Pure: events -> a sparse, horizontal "storyline" of milestone cards.
// A shared spine (recon -> domains listed) forks into one lane (raia) per host;
// each lane starts with a domain card and flows through one card per phase, with
// tool/llm/reasoning noise collapsed into the enclosing phase card.
const INFRA = new Set(['session_start', 'session_end', 'heartbeat'])
const ROLLUP = new Set(['tool_run', 'tool_call', 'llm_call', 'reasoning'])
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

  // ---- Spine (global / host-less) ----
  const spine = []
  spine.push({ id: 's:recon', type: 'recon', host: null, phase: 'recon',
    label: 'Recon iniciado', actions: 0, subEvents: [], detail: {} })
  spine.push({ id: 's:domains', type: 'domains', host: null, phase: 'recon',
    label: `${hostOrder.length} domínios listados`, actions: 0, subEvents: [], detail: { hosts: hostOrder } })

  // ---- Lanes (per host) ----
  const lanes = hostOrder.map((host) => ({ host, cards: [] }))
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
  // Cascade the lane heads in discovery order: only the FIRST domain forks off the
  // Domains card; each subsequent domain chains off the previous domain's head. This
  // keeps the timeline a single clean spine instead of a 17-line fan from one node.
  const domainsId = 's:domains'
  let prevHead = domainsId
  for (const lane of lanes) {
    if (!lane.cards.length) continue
    const head = lane.cards[0]
    const kind = prevHead === domainsId ? 'fork' : 'sequence'
    edges.push({ id: `${prevHead}~>${head.id}`, source: prevHead, target: head.id, kind })
    prevHead = head.id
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
