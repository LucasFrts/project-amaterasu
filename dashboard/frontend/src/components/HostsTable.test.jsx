import { render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import HostsTable from './HostsTable'

describe('HostsTable', () => {
  it('renders one row per subdomain', () => {
    const subdomains = [
      { host: 'a.t.com', tier: 'core', tech: ['nginx'], phase: 'hunt' },
      { host: 'b.t.com', tier: 'internal', tech: [], phase: 'init' },
    ]
    render(<HostsTable subdomains={subdomains} />)
    expect(screen.getByText('a.t.com')).toBeInTheDocument()
    expect(screen.getByText('b.t.com')).toBeInTheDocument()
    expect(screen.getByText('nginx')).toBeInTheDocument()
  })
})
