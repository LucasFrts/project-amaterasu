import { render, screen } from '@testing-library/react'
import { describe, it, expect } from 'vitest'
import { ReactFlowProvider } from 'reactflow'
import NodeCard from './NodeCard'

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
})
