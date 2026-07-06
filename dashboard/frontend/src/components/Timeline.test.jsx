import { render, screen } from '@testing-library/react'
import { describe, it, expect } from 'vitest'
import Timeline from './Timeline'

describe('Timeline tool_run rendering', () => {
  const ev = (detail) => [{ ts: '2026-06-30T10:00:00Z', type: 'tool_run', host: 'x.com', detail }]

  it('shows command, exit and a link to the evidence file', () => {
    render(<Timeline apex="airbnb.com" events={ev({
      tool: 'subfinder', exit: 0, ran: true, command: 'subfinder -d x.com',
      result_ref: 'evidence/tool_3.txt', stdout_bytes: 0,
    })} />)
    expect(screen.getByText(/subfinder -d x.com/)).toBeInTheDocument()
    const link = screen.getByRole('link', { name: /tool_3.txt/ })
    expect(link.getAttribute('href')).toContain('/api/targets/airbnb.com/evidence/evidence/tool_3.txt')
  })

  it('surfaces stderr and flags a failed run', () => {
    render(<Timeline apex="airbnb.com" events={ev({
      tool: 'httpx', exit: 1, ran: true, command: 'httpx', stderr_summary: 'dns error',
      result_ref: 'evidence/tool_4.txt',
    })} />)
    expect(screen.getByText(/dns error/)).toBeInTheDocument()
    expect(screen.getByText(/exit 1/)).toBeInTheDocument()
  })
})

describe('Timeline other event types', () => {
  it('renders a tool_call with a clean tool name and the request line', () => {
    render(<Timeline apex="x" events={[{ ts: 't', type: 'tool_call', detail: {
      tool: 'mcp__burp__send_http1_request', ok: true, duration_ms: 182, result_len: 1673,
      args_summary: "{'content': 'GET /v2/search HTTP/1.1\\nHost: api.airbnb.com'}",
    } }]} />)
    expect(screen.getByText(/burp · send_http1_request/)).toBeInTheDocument()
    expect(screen.getByText(/GET \/v2\/search HTTP\/1.1/)).toBeInTheDocument()
  })

  it('renders heartbeat compactly without raw {}', () => {
    render(<Timeline apex="x" events={[{ ts: 't', type: 'heartbeat', host: 'api.x', detail: {} }]} />)
    expect(screen.getByText(/♥ heartbeat/)).toBeInTheDocument()
    expect(screen.queryByText('{}')).not.toBeInTheDocument()
  })

  it('renders llm_call with model, tokens and dash cost for deepseek', () => {
    render(<Timeline apex="x" events={[{ ts: 't', type: 'llm_call', detail: {
      model: 'deepseek-v4-flash', input_tokens: 1200, output_tokens: 340, cost_usd: null, num_turns: 2,
    } }]} />)
    expect(screen.getByText(/deepseek-v4-flash/)).toBeInTheDocument()
    expect(screen.getByText(/1200→340 tok/)).toBeInTheDocument()
    expect(screen.getByText(/—/)).toBeInTheDocument()
  })

  it('renders phase_change as an arrow', () => {
    render(<Timeline apex="x" events={[{ ts: 't', type: 'phase_change', detail: { old: 'fingerprint', new: 'triage' } }]} />)
    expect(screen.getByText(/triage/)).toBeInTheDocument()
  })
})
