import { render, screen, fireEvent } from '@testing-library/react'
import { describe, it, expect } from 'vitest'
import FlowView from './FlowView'

const T = (s) => `2026-06-30T00:00:${String(s).padStart(2, '0')}Z`
const EV = [
  { id: 'e1', ts: T(1), host: null, phase: 'recon', type: 'tool_run', detail: { tool: 'subfinder' } },
  { id: 'e2', ts: T(2), host: 'a.x', phase: 'hunt', type: 'tool_run', detail: { tool: 'httpx', exit: 0 } },
  { id: 'e3', ts: T(3), host: 'a.x', phase: 'hunt', type: 'heartbeat', detail: {} },
  { id: 'e4', ts: T(4), host: 'a.x', phase: 'hunt', type: 'decision', detail: { summary: 'skip' } },
]

describe('FlowView', () => {
  it('renders a lane label per lane and a point per work event', () => {
    render(<FlowView apex="x" events={EV} />)
    expect(screen.getByText('global')).toBeInTheDocument()
    expect(screen.getByText('a.x')).toBeInTheDocument()
    // 3 work events (e1,e2,e4); heartbeat excluded
    expect(screen.getAllByTestId('flow-point')).toHaveLength(3)
  })

  it('opens the detail panel when a point is clicked', () => {
    render(<FlowView apex="x" events={EV} />)
    fireEvent.click(screen.getAllByTestId('flow-point')[0])
    expect(screen.getByText(/close/)).toBeInTheDocument()
  })

  it('shows an empty state with no work events', () => {
    render(<FlowView apex="x" events={[]} />)
    expect(screen.getByText(/waiting for activity/i)).toBeInTheDocument()
  })
})
