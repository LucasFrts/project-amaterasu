import { render, screen } from '@testing-library/react'
import { describe, it, expect, vi } from 'vitest'
import DetailPanel from './DetailPanel'

describe('DetailPanel', () => {
  it('renders organized fields for a tool_run', () => {
    render(<DetailPanel apex="x" onClose={() => {}}
      selected={{ id: 'e1', type: 'tool_run', host: 'a.x', data: { tool: 'nuclei', exit: 0, args: '-u https://a.x' } }} />)
    expect(screen.getByText('tool')).toBeInTheDocument()
    expect(screen.getByText('nuclei')).toBeInTheDocument()
    expect(screen.getByText('exit')).toBeInTheDocument()
  })

  it('falls back to JSON for unknown detail', () => {
    render(<DetailPanel apex="x" onClose={() => {}}
      selected={{ id: 'e9', type: 'mystery', host: null, data: { weird: 1 } }} />)
    expect(screen.getByText(/"weird": 1/)).toBeInTheDocument()
  })

  it('calls onClose', async () => {
    const onClose = vi.fn()
    render(<DetailPanel apex="x" onClose={onClose} selected={{ id: 'e1', type: 'decision', host: null, data: {} }} />)
    screen.getByText(/close/).click()
    expect(onClose).toHaveBeenCalled()
  })
})
