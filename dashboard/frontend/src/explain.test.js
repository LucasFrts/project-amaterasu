import { describe, it, expect } from 'vitest'
import { explain } from './explain'

describe('explain — milestone card', () => {
  const card = {
    type: 'phase', host: 'api.x', phase: 'hunt', label: 'Hunt · 3 ações',
    detail: {},
    subEvents: [
      { type: 'tool_run', detail: { tool: 'nuclei', exit: 0 } },
      { type: 'tool_run', detail: { tool: 'sqlmap', exit: 0 } },
      { type: 'reasoning', detail: { summary: 'redirect reaches internal metadata' } },
    ],
  }
  it('headlines the host + phase and counts actions with tool names', () => {
    const r = explain(card)
    expect(r.headline).toMatch(/api\.x/)
    expect(r.headline).toMatch(/hunt/i)
    expect(r.lines.join(' ')).toMatch(/nuclei/)
    expect(r.lines.join(' ')).toMatch(/sqlmap/)
  })
  it('quotes the latest reasoning summary', () => {
    const r = explain(card)
    expect(r.quotes.join(' ')).toMatch(/internal metadata/)
  })
})

describe('explain — raw Map node with neighbors', () => {
  const node = { type: 'tool_run', host: 'api.x', phase: 'hunt', detail: { tool: 'nuclei', exit: 0 } }
  it('explains the step position and the prev/next relation', () => {
    const r = explain(node, {
      neighbors: { prev: { label: 'httpx → exit 0' }, next: { label: 'sqlmap → exit 0' }, index: 1, count: 3 },
    })
    expect(r.lines.join(' ')).toMatch(/2\/3/)              // step 2 of 3
    expect(r.lines.join(' ')).toMatch(/depois de.*httpx/)
    expect(r.lines.join(' ')).toMatch(/antes de.*sqlmap/)
  })
})

describe('explain — finding', () => {
  it('states the outcome', () => {
    const r = explain({ type: 'finding', host: 'api.x', detail: { vuln_class: 'ssrf', confirmed: true } })
    expect(r.outcome).toMatch(/ssrf/i)
    expect(r.outcome).toMatch(/✓|confirmad/i)
  })
})
