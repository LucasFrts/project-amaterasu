import { describe, it, expect } from 'vitest'
import { layoutStoryline } from './laneLayout'
import { buildStoryline } from './storyline'

const T = (s) => `2026-06-30T00:00:${String(s).padStart(2, '0')}Z`
const EV = [
  { id: 'e1', ts: T(1), host: null, phase: 'recon', type: 'tool_run', detail: { tool: 'subfinder' } },
  { id: 'e2', ts: T(2), host: 'api.x', phase: 'triage', type: 'tool_run', detail: { tool: 'httpx' } },
  { id: 'e3', ts: T(3), host: 'cdn.x', phase: 'triage', type: 'tool_run', detail: { tool: 'httpx' } },
]

describe('layoutStoryline', () => {
  it('places the spine on lane 0 (y=0) and each host on its own row', () => {
    const out = layoutStoryline(buildStoryline(EV), { laneH: 120 })
    const recon = out.nodes.find((n) => n.id === 's:recon')
    const apiDomain = out.nodes.find((n) => n.id === 'h:api.x')
    const cdnDomain = out.nodes.find((n) => n.id === 'h:cdn.x')
    expect(recon.position.y).toBe(0)
    expect(apiDomain.position.y).toBe(120)
    expect(cdnDomain.position.y).toBe(240)
  })

  it('puts a domain card to the right of the spine and increases x along a lane', () => {
    const out = layoutStoryline(buildStoryline(EV), { colW: 260 })
    const apiDomain = out.nodes.find((n) => n.id === 'h:api.x')
    const apiPhase = out.nodes.find((n) => n.data.type === 'phase' && n.data.host === 'api.x')
    expect(apiDomain.position.x).toBeGreaterThan(0)
    expect(apiPhase.position.x).toBeGreaterThan(apiDomain.position.x)
  })

  it('shapes every node for NodeCard (type:card, data carries the card)', () => {
    const out = layoutStoryline(buildStoryline(EV))
    for (const n of out.nodes) {
      expect(n.type).toBe('card')
      expect(n.data.label).toBeDefined()
      expect(typeof n.position.x).toBe('number')
    }
  })

  it('indents a subdomain lane right of its parent by depth', () => {
    const NEST = [
      { id: 'n1', ts: T(1), host: 'shop.io', phase: 'recon', type: 'tool_run', detail: { tool: 'subfinder' } },
      { id: 'n2', ts: T(2), host: 'api.shop.io', phase: 'fingerprint', type: 'tool_run', detail: { tool: 'httpx' } },
    ]
    const out = layoutStoryline(buildStoryline(NEST), { colW: 260 })
    const rootHead = out.nodes.find((n) => n.id === 'h:shop.io')
    const subHead = out.nodes.find((n) => n.id === 'h:api.shop.io')
    // subdomain head sits one column right of the root head (depth 1)
    expect(subHead.position.x).toBe(rootHead.position.x + 260)
  })
})
