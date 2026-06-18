import { render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import StatusPill from './StatusPill'

describe('StatusPill', () => {
  it('renders green for running', () => {
    render(<StatusPill status="running" />)
    expect(screen.getByText(/running/i)).toBeInTheDocument()
    expect(screen.getByTestId('status-pill')).toHaveClass('bg-green-500')
  })

  it('renders red for crashed', () => {
    render(<StatusPill status="crashed" />)
    expect(screen.getByTestId('status-pill')).toHaveClass('bg-red-500')
  })

  it('renders amber for token-exhausted', () => {
    render(<StatusPill status="token-exhausted" />)
    expect(screen.getByTestId('status-pill')).toHaveClass('bg-amber-500')
  })

  it('renders gray for idle', () => {
    render(<StatusPill status="idle" />)
    expect(screen.getByTestId('status-pill')).toHaveClass('bg-slate-500')
  })

  it('renders blue for done', () => {
    render(<StatusPill status="done" />)
    expect(screen.getByTestId('status-pill')).toHaveClass('bg-blue-500')
  })
})
