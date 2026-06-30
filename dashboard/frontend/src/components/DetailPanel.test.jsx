import { render, screen } from '@testing-library/react'
import { describe, it, expect } from 'vitest'
import DetailPanel from './DetailPanel'

describe('DetailPanel', () => {
  it('renders the explain headline and action lines for a milestone card', () => {
    render(<DetailPanel apex="x" onClose={() => {}}
      selected={{ id: 'p1', type: 'phase', host: 'api.x', phase: 'hunt', label: 'Hunt · 2 ações',
        detail: {},
        subEvents: [
          { type: 'tool_run', detail: { tool: 'nuclei', exit: 0 } },
          { type: 'reasoning', detail: { summary: 'reaches metadata' } },
        ] }} />)
    expect(screen.getByRole('heading')).toHaveTextContent(/api\.x/)
    expect(screen.getByText(/nuclei/)).toBeInTheDocument()
    expect(screen.getByText(/reaches metadata/)).toBeInTheDocument()
  })

  it('explains a raw Map node relation via neighbors prop', () => {
    render(<DetailPanel apex="x" onClose={() => {}}
      neighbors={{ prev: { label: 'httpx → exit 0' }, next: null, index: 1, count: 2 }}
      selected={{ id: 'e2', type: 'tool_run', host: 'api.x', data: { tool: 'nuclei', exit: 0 } }} />)
    expect(screen.getByText(/2\/2/)).toBeInTheDocument()
    expect(screen.getByText(/httpx/)).toBeInTheDocument()
  })

  it('keeps the raw JSON available behind a details toggle', () => {
    render(<DetailPanel apex="x" onClose={() => {}}
      selected={{ id: 'e2', type: 'tool_run', host: 'api.x', data: { tool: 'nuclei', exit: 0 } }} />)
    expect(screen.getByText('raw')).toBeInTheDocument()
  })

  it('returns null when nothing selected', () => {
    const { container } = render(<DetailPanel apex="x" onClose={() => {}} selected={null} />)
    expect(container).toBeEmptyDOMElement()
  })
})
