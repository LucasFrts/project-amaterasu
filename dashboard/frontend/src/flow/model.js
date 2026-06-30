const INFRA = new Set(['session_start', 'session_end', 'phase_change', 'heartbeat'])

const secs = (ts) => {
  const ms = Date.parse(ts)
  return Number.isNaN(ms) ? null : ms / 1000
}

// Compressed-time swimlane model. Pure: (events, opts) -> render-ready shape.
// Idle gaps between consecutive events are clamped so 180 heartbeats and bursty
// tool_calls don't blow up the X axis; order is preserved.
export function buildFlowModel(events, { gapClampSec = 5, pxPerSec = 8 } = {}) {
  const sorted = [...(events || [])]
    .filter((e) => e && e.ts)
    .sort((a, b) => (a.ts > b.ts ? 1 : a.ts < b.ts ? -1 : 0))
  if (!sorted.length) return { lanes: [], phases: [], width: 0, activeHost: null }

  // X position per event id (compressed time over ALL events incl. infra).
  const xById = new Map()
  let x = 0
  let prev = null
  for (const e of sorted) {
    const t = secs(e.ts)
    if (prev !== null && t !== null) {
      x += Math.min(Math.max(0, t - prev), gapClampSec) * pxPerSec
    } else if (prev !== null) {
      x += gapClampSec * pxPerSec // unparseable ts -> uniform step
    }
    if (t !== null) prev = t
    xById.set(e.id, x)
  }
  const width = x + 40

  // Lanes: GLOBAL first, then hosts in first-appearance order.
  const laneOrder = ['GLOBAL']
  const laneMap = new Map([['GLOBAL', []]])
  for (const e of sorted) {
    if (INFRA.has(e.type)) continue
    const key = e.host || 'GLOBAL'
    if (!laneMap.has(key)) { laneMap.set(key, []); laneOrder.push(key) }
    laneMap.get(key).push({
      id: e.id, type: e.type, x: xById.get(e.id), laneKey: key,
      host: e.host || null, phase: e.phase || null, ts: e.ts, detail: e.detail || {},
    })
  }

  // Active host = host of the last heartbeat (fallback: last work event's host).
  let activeHost = null
  for (let i = sorted.length - 1; i >= 0; i--) {
    if (sorted[i].type === 'heartbeat' && sorted[i].host) { activeHost = sorted[i].host; break }
  }

  const lanes = laneOrder.map((key) => ({
    key,
    label: key === 'GLOBAL' ? 'global' : key,
    points: laneMap.get(key),
    active: key !== 'GLOBAL' && key === activeHost,
  }))

  // Phase bands from global phase_change events.
  const changes = sorted.filter((e) => e.type === 'phase_change')
  const phases = changes.map((e, i) => ({
    phase: e.phase,
    x0: xById.get(e.id),
    x1: i + 1 < changes.length ? xById.get(changes[i + 1].id) : width,
  }))

  return { lanes, phases, width, activeHost }
}
