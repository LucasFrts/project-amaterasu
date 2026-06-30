import { describe, it, expect } from 'vitest'
import { buildStoryline } from './storyline'

const T = (s) => `2026-06-30T00:00:${String(s).padStart(2, '0')}Z`
const EV = [
  { id: 'e0', ts: T(0), host: null, phase: 'recon', type: 'phase_change', detail: {} },
  { id: 'e1', ts: T(1), host: null, phase: 'recon', type: 'tool_run', detail: { tool: 'subfinder', exit: 0 } },
  { id: 'e2', ts: T(2), host: 'api.x', phase: 'triage', type: 'phase_change', detail: {} },
  { id: 'e3', ts: T(3), host: 'api.x', phase: 'triage', type: 'tool_run', detail: { tool: 'httpx', exit: 0 } },
  { id: 'e4', ts: T(4), host: 'api.x', phase: 'hunt', type: 'phase_change', detail: {} },
  { id: 'e5', ts: T(5), host: 'api.x', phase: 'hunt', type: 'tool_run', detail: { tool: 'nuclei', exit: 0 } },
  { id: 'e6', ts: T(6), host: 'api.x', phase: 'hunt', type: 'reasoning', detail: { summary: 'redirect reaches metadata' } },
  { id: 'e7', ts: T(7), host: 'api.x', phase: 'hunt', type: 'finding', detail: { vuln_class: 'ssrf', confirmed: true } },
  { id: 'e8', ts: T(8), host: 'cdn.x', phase: 'triage', type: 'tool_run', detail: { tool: 'httpx', exit: 0 } },
]

describe('buildStoryline', () => {
  it('starts the spine with a recon card and a domains-listed card', () => {
    const s = buildStoryline(EV)
    expect(s.spine[0].type).toBe('recon')
    expect(s.spine.some((c) => c.type === 'domains')).toBe(true)
    const domains = s.spine.find((c) => c.type === 'domains')
    expect(domains.label).toMatch(/2 dom/i)   // api.x + cdn.x
  })

  it('makes one lane per host, each starting with a domain card', () => {
    const s = buildStoryline(EV)
    expect(s.lanes.map((l) => l.host)).toEqual(['api.x', 'cdn.x'])
    expect(s.lanes[0].cards[0].type).toBe('host')
    expect(s.lanes[0].cards[0].host).toBe('api.x')
  })

  it('collapses tool/reasoning into the enclosing phase card with an action count', () => {
    const s = buildStoryline(EV)
    const huntCard = s.lanes[0].cards.find((c) => c.type === 'phase' && c.phase === 'hunt')
    expect(huntCard.actions).toBe(2)                         // nuclei + reasoning
    expect(huntCard.subEvents.map((e) => e.id)).toEqual(['e5', 'e6'])
    expect(huntCard.label).toMatch(/hunt/i)
    expect(huntCard.label).toMatch(/2/)
  })

  it('keeps finding as its own standalone card', () => {
    const s = buildStoryline(EV)
    const cards = s.lanes[0].cards
    expect(cards.some((c) => c.type === 'finding' && c.detail.vuln_class === 'ssrf')).toBe(true)
  })

  it('forks from domains-listed to each lane domain card and chains lane cards', () => {
    const s = buildStoryline(EV)
    const domainsId = s.spine.find((c) => c.type === 'domains').id
    expect(s.edges).toEqual(expect.arrayContaining([
      expect.objectContaining({ source: domainsId, target: s.lanes[0].cards[0].id, kind: 'fork' }),
    ]))
    // lane chain: domain -> triage -> hunt -> finding (sequence)
    const laneIds = s.lanes[0].cards.map((c) => c.id)
    expect(s.edges).toEqual(expect.arrayContaining([
      expect.objectContaining({ source: laneIds[0], target: laneIds[1], kind: 'sequence' }),
    ]))
  })

  it('returns empty structure for no events', () => {
    expect(buildStoryline([])).toEqual({ spine: [], lanes: [], edges: [] })
  })
})
