import { describe, it, expect } from 'vitest'
import { buildFlowModel } from './model'

const T = (s) => `2026-06-30T00:00:${String(s).padStart(2, '0')}Z`
const EV = [
  { id: 'e0', ts: T(0), host: null, phase: 'recon', type: 'phase_change', detail: {} },
  { id: 'e1', ts: T(1), host: null, phase: 'recon', type: 'tool_run', detail: { tool: 'subfinder' } },
  { id: 'e2', ts: T(2), host: 'a.x', phase: 'hunt', type: 'phase_change', detail: {} },
  { id: 'e3', ts: T(3), host: 'a.x', phase: 'hunt', type: 'tool_run', detail: { tool: 'httpx', exit: 0 } },
  { id: 'e4', ts: T(40), host: 'a.x', phase: 'hunt', type: 'heartbeat', detail: {} }, // 37s gap -> clamped
  { id: 'e5', ts: T(41), host: 'a.x', phase: 'hunt', type: 'decision', detail: { summary: 'skip' } },
]

describe('buildFlowModel', () => {
  it('splits a GLOBAL lane plus one lane per host, in appearance order', () => {
    const m = buildFlowModel(EV)
    expect(m.lanes.map((l) => l.key)).toEqual(['GLOBAL', 'a.x'])
  })

  it('excludes infra (phase_change/heartbeat) from points', () => {
    const m = buildFlowModel(EV)
    const allTypes = m.lanes.flatMap((l) => l.points.map((p) => p.type))
    expect(allTypes).not.toContain('phase_change')
    expect(allTypes).not.toContain('heartbeat')
    expect(allTypes).toEqual(expect.arrayContaining(['tool_run', 'decision']))
  })

  it('clamps idle gaps (37s gap costs the same as the clamp)', () => {
    const m = buildFlowModel(EV, { gapClampSec: 5, pxPerSec: 8 })
    const x = {}
    m.lanes.flatMap((l) => l.points).forEach((p) => { x[p.id] = p.x })
    // e3 (t3) -> e5 (t41): the e4 step (t3->t40=37s) clamps to 5s, e40->41=1s
    // so x(e5)-x(e3) = (5 + 1) * 8 = 48, not (37+1)*8
    expect(x.e5 - x.e3).toBe(48)
  })

  it('derives phase bands and active host from the last heartbeat', () => {
    const m = buildFlowModel(EV)
    expect(m.phases.map((p) => p.phase)).toEqual(['recon', 'hunt'])
    expect(m.activeHost).toBe('a.x')
    expect(m.lanes.find((l) => l.key === 'a.x').active).toBe(true)
  })

  it('returns an empty model for no events', () => {
    expect(buildFlowModel([])).toEqual({ lanes: [], phases: [], width: 0, activeHost: null })
  })
})
