import { describe, it, expect } from 'vitest'
import { summarize, driverLabel } from './copilotView'

describe('summarize', () => {
  it('counts in/out of scope and passes cards through', () => {
    const snap = {
      surface: [
        { url: 'https://h/x', in_scope: true },
        { url: 'https://evil/y', in_scope: false },
      ],
      cards: [{ vuln_class: 'idor', url: 'https://h/x' }],
    }
    const v = summarize(snap)
    expect(v.inScopeCount).toBe(1)
    expect(v.outScopeCount).toBe(1)
    expect(v.cards).toHaveLength(1)
  })

  it('tolerates an empty snapshot', () => {
    expect(summarize({})).toEqual({ inScopeCount: 0, outScopeCount: 0, cards: [] })
  })
})

describe('driverLabel', () => {
  it('labels agent vs operator', () => {
    expect(driverLabel({ holder: 'agent' })).toMatch(/AGENT DRIVING/)
    expect(driverLabel({ holder: 'operator' })).toMatch(/YOU HAVE CONTROL/)
    expect(driverLabel(undefined)).toMatch(/YOU HAVE CONTROL/)
  })
})
