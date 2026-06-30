import { render, screen } from '@testing-library/react'
import { describe, it, expect } from 'vitest'
import { ReactFlowProvider } from 'reactflow'
import NodeCard, { NODE_STYLE } from './NodeCard'

const wrap = (ui) => render(<ReactFlowProvider>{ui}</ReactFlowProvider>)

describe('NodeCard', () => {
  it('renders a reasoning summary', () => {
    wrap(<NodeCard data={{ type: 'reasoning', host: 'a.x', data: { summary: 'reflected param' } }} />)
    expect(screen.getByText(/reflected param/)).toBeInTheDocument()
  })
  it('renders a tool_run with exit code', () => {
    wrap(<NodeCard data={{ type: 'tool_run', host: 'a.x', data: { tool: 'httpx', exit: 0 } }} />)
    expect(screen.getByText(/httpx/)).toBeInTheDocument()
  })
  it('pulses the dot when the host is active', () => {
    wrap(<NodeCard data={{ type: 'host', host: 'a.x', active: true, data: {} }} />)
    expect(screen.getByTestId('node-dot').className).toMatch(/animate-pulse/)
  })
  it('does not pulse an inactive host', () => {
    wrap(<NodeCard data={{ type: 'host', host: 'a.x', data: {} }} />)
    expect(screen.getByTestId('node-dot').className).not.toMatch(/animate-pulse/)
  })
  it('titles tool_run semantically', () => {
    wrap(<NodeCard data={{ type: 'tool_run', host: 'a.x', data: { tool: 'nuclei', exit: 0 } }} />)
    expect(screen.getByText('nuclei → exit 0')).toBeInTheDocument()
  })
  it('titles a decision semantically', () => {
    wrap(<NodeCard data={{ type: 'decision', host: 'a.x', data: { summary: 'skip xss' } }} />)
    expect(screen.getByText(/decision: skip xss/)).toBeInTheDocument()
  })
  it('exposes llm_call and tool_call styles for toggling', () => {
    expect(NODE_STYLE.llm_call).toBeTruthy()
    expect(NODE_STYLE.tool_call).toBeTruthy()
  })
})
