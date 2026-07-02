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

  it('forks only the first lane head from domains, then cascades lane heads in timeline order', () => {
    const s = buildStoryline(EV)
    const domainsId = s.spine.find((c) => c.type === 'domains').id
    // exactly one edge leaves the Domains card (no 17-line fan): the first lane head
    const fromDomains = s.edges.filter((e) => e.source === domainsId)
    expect(fromDomains).toHaveLength(1)
    expect(fromDomains[0]).toMatchObject({ target: s.lanes[0].cards[0].id, kind: 'fork' })
    // subsequent lane heads chain off the previous lane head, not off Domains
    expect(s.edges).toEqual(expect.arrayContaining([
      expect.objectContaining({
        source: s.lanes[0].cards[0].id, target: s.lanes[1].cards[0].id, kind: 'sequence',
      }),
    ]))
    // within-lane chain still holds: domain -> phase -> finding (sequence)
    const laneIds = s.lanes[0].cards.map((c) => c.id)
    expect(s.edges).toEqual(expect.arrayContaining([
      expect.objectContaining({ source: laneIds[0], target: laneIds[1], kind: 'sequence' }),
    ]))
  })

  it('nests a subdomain under its parent domain recon (not as a flat sibling)', () => {
    const NEST = [
      { id: 'n0', ts: T(0), host: null, phase: 'recon', type: 'phase_change', detail: {} },
      { id: 'n1', ts: T(1), host: 'shop.io', phase: 'recon', type: 'tool_run', detail: { tool: 'subfinder' } },
      { id: 'n2', ts: T(2), host: 'api.shop.io', phase: 'fingerprint', type: 'phase_change', detail: {} },
      { id: 'n3', ts: T(3), host: 'api.shop.io', phase: 'fingerprint', type: 'tool_run', detail: { tool: 'httpx' } },
    ]
    const s = buildStoryline(NEST)
    // lanes are parent-before-child; the subdomain lane is depth 1
    expect(s.lanes.map((l) => l.host)).toEqual(['shop.io', 'api.shop.io'])
    const subLane = s.lanes.find((l) => l.host === 'api.shop.io')
    expect(subLane.depth).toBe(1)
    const subHead = subLane.cards[0].id
    const reconCard = s.lanes[0].cards.find((c) => c.type === 'phase' && c.phase === 'recon')

    // subdomain branches from the parent's recon card — not from the Domains card
    expect(s.edges).toEqual(expect.arrayContaining([
      expect.objectContaining({ source: reconCard.id, target: subHead, kind: 'fork' }),
    ]))
    expect(s.edges.some((e) => e.source === 's:domains' && e.target === subHead)).toBe(false)
    // the root domain still forks off Domains
    expect(s.edges).toEqual(expect.arrayContaining([
      expect.objectContaining({ source: 's:domains', target: s.lanes[0].cards[0].id, kind: 'fork' }),
    ]))
  })

  it('returns empty structure for no events', () => {
    expect(buildStoryline([])).toEqual({ spine: [], lanes: [], edges: [] })
  })
})

it('collapses a triage_batch event into the enclosing phase card, like llm_call', () => {
  const events = [
    { id: 'e0', ts: 't0', host: 'a.x', phase: 'triage', type: 'triage_batch',
      detail: { batch_hosts: ['a.x'], model: 'deepseek-v4-flash', suspected_count: 0 } },
  ]
  const story = buildStoryline(events)
  const lane = story.lanes.find((l) => l.host === 'a.x')
  const phaseCard = lane.cards.find((c) => c.type === 'phase' && c.phase === 'triage')
  expect(phaseCard).toBeTruthy()
  expect(phaseCard.subEvents.some((e) => e.type === 'triage_batch')).toBe(true)
})
