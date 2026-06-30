import { render, screen } from '@testing-library/react'
import { describe, it, expect } from 'vitest'
import MapStatusBar from './MapStatusBar'

describe('MapStatusBar', () => {
  it('shows status, phase and the active host', () => {
    render(<MapStatusBar runtime={{ status: 'running', phase: 'fingerprint', activeHost: 'api.airbnb.com' }} />)
    expect(screen.getByText('Running')).toBeInTheDocument()
    expect(screen.getByText('fingerprint')).toBeInTheDocument()
    expect(screen.getByTestId('active-host')).toHaveTextContent('api.airbnb.com')
  })

  it('hides the active-host chip when none is set', () => {
    render(<MapStatusBar runtime={{ status: 'idle', phase: 'init', activeHost: null }} />)
    expect(screen.queryByTestId('active-host')).toBeNull()
  })
})
