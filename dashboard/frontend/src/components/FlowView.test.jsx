import { render, screen, fireEvent } from '@testing-library/react'
import { describe, it, expect, vi } from 'vitest'

// ReactFlow has no layout engine in jsdom — render nodes/edges as simple DOM so
// we can assert on card labels and click handling without the SVG canvas.
vi.mock('reactflow', () => ({
  __esModule: true,
  default: ({ nodes, onNodeClick }) => (
    <div data-testid="rf">
      {nodes.map((n) => (
        <button key={n.id} data-testid="card" onClick={() => onNodeClick({}, n)}>
          {n.data.label}
        </button>
      ))}
    </div>
  ),
  Background: () => null, Controls: () => null, MiniMap: () => null,
}))

import FlowView from './FlowView'

const T = (s) => `2026-06-30T00:00:${String(s).padStart(2, '0')}Z`
const EV = [
  { id: 'e1', ts: T(1), host: null, phase: 'recon', type: 'tool_run', detail: { tool: 'subfinder' } },
  { id: 'e2', ts: T(2), host: 'api.x', phase: 'hunt', type: 'tool_run', detail: { tool: 'nuclei', exit: 0 } },
  { id: 'e3', ts: T(3), host: 'api.x', phase: 'hunt', type: 'reasoning', detail: { summary: 'reaches metadata' } },
]

describe('FlowView', () => {
  it('renders milestone cards (recon, domain, phase) — not glyph dots', () => {
    render(<FlowView apex="x" events={EV} />)
    expect(screen.getByText('Recon iniciado')).toBeInTheDocument()
    expect(screen.getByText('api.x')).toBeInTheDocument()
    expect(screen.getByText(/Hunt · 2 ações/)).toBeInTheDocument()
  })

  it('opens the detail panel with the card narrative on click', () => {
    render(<FlowView apex="x" events={EV} />)
    fireEvent.click(screen.getByText(/Hunt · 2 ações/))
    expect(screen.getByText(/reaches metadata/)).toBeInTheDocument()
  })

  it('shows the empty state when no events', () => {
    render(<FlowView apex="x" events={[]} />)
    expect(screen.getByText(/waiting for activity/i)).toBeInTheDocument()
  })
})
