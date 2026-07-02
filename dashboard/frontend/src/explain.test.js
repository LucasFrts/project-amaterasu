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

describe('explain — llm_call raw node with thoughts', () => {
  const node = {
    type: 'llm_call', host: 'api.x', phase: 'hunt',
    detail: {
      model: 'deepseek-v4-pro', input_tokens: 100, output_tokens: 40,
      thoughts: [
        { text: 'checking login form', reasoning: 'fingerprint shows a login form, testing it',
          tool_calls: [{ name: 'shell', args: 'curl https://api.x/login' }] },
        { text: 'trying sqli payload', reasoning: '',
          tool_calls: [{ name: 'mcp__burp__send_http1_request', args: "content: 'GET /login?u=1\\' OR 1=1--'" }] },
      ],
    },
  }
  it('quotes each turn\'s reasoning (falling back to text when reasoning is empty)', () => {
    const r = explain(node)
    expect(r.quotes).toContain('fingerprint shows a login form, testing it')
    expect(r.quotes).toContain('trying sqli payload')   // fallback to text, reasoning was ''
  })
  it('lists each tool call as name(args)', () => {
    const r = explain(node)
    expect(r.lines.join(' ')).toMatch(/shell\(curl https:\/\/api\.x\/login\)/)
    expect(r.lines.join(' ')).toMatch(/mcp__burp__send_http1_request\(/)
  })
})

describe('explain — llm_call with no thoughts field', () => {
  it('does not crash on an older event with no thoughts key', () => {
    const node = { type: 'llm_call', host: 'api.x', detail: { model: 'deepseek-v4-flash' } }
    const r = explain(node)
    expect(r.quotes).toEqual([])
  })
})

describe('explain — phase rollup card with an llm_call sub-event', () => {
  const card = {
    type: 'phase', host: 'api.x', phase: 'hunt', label: 'Hunt · 1 ação',
    detail: {},
    subEvents: [
      { type: 'llm_call', detail: { model: 'deepseek-v4-pro',
        thoughts: [{ text: 'probing the redirect param', reasoning: '',
          tool_calls: [{ name: 'shell', args: 'curl -I https://api.x/go?url=1' }] }] } },
    ],
  }
  it('surfaces the sub-event\'s thoughts as quotes on the rollup card', () => {
    const r = explain(card)
    expect(r.quotes).toContain('probing the redirect param')
  })
})

describe('explain — triage_batch raw node', () => {
  const node = {
    type: 'triage_batch', host: 'a.x', phase: 'triage',
    detail: { batch_hosts: ['a.x', 'b.x', 'c.x'], model: 'deepseek-v4-flash', suspected_count: 1 },
  }
  it('lists the host group', () => {
    const r = explain(node)
    expect(r.lines.join(' ')).toMatch(/3 hosts/)
    expect(r.lines.join(' ')).toMatch(/a\.x/)
    expect(r.lines.join(' ')).toMatch(/b\.x/)
    expect(r.lines.join(' ')).toMatch(/c\.x/)
  })
})

describe('explain — phase rollup card with a triage_batch sub-event', () => {
  const card = {
    type: 'phase', host: 'a.x', phase: 'triage', label: 'Triage · 1 ação',
    detail: {},
    subEvents: [
      { type: 'triage_batch', detail: { batch_hosts: ['a.x', 'b.x'], model: 'deepseek-v4-flash', suspected_count: 0 } },
    ],
  }
  it('surfaces the host group on the rollup card', () => {
    const r = explain(card)
    expect(r.lines.join(' ')).toMatch(/2 hosts/)
  })
})
