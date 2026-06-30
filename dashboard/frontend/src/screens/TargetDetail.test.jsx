import { render, screen, waitFor, fireEvent } from '@testing-library/react'
import { describe, it, expect, vi, beforeEach } from 'vitest'

vi.mock('../api', () => ({
  fetchTarget: vi.fn().mockResolvedValue({ name: 'x', status: 'running', subdomains: [] }),
  fetchEvents: vi.fn().mockResolvedValue([]),
  openEventStream: vi.fn(() => ({ close() {} })),
  fetchGraph: vi.fn().mockResolvedValue({ nodes: [], edges: [] }),
  postDirective: vi.fn(),
}))

import TargetDetail from './TargetDetail'

describe('TargetDetail tabs', () => {
  beforeEach(() => vi.clearAllMocks())
  it('shows Flow and Logs tabs (not Timeline)', async () => {
    render(<TargetDetail apex="x" onBack={() => {}} />)
    await waitFor(() => expect(screen.getByText('Flow')).toBeInTheDocument())
    expect(screen.getByText('Logs')).toBeInTheDocument()
    expect(screen.queryByText('Timeline')).toBeNull()
  })

  it('renders the Flow empty state when Flow is selected', async () => {
    render(<TargetDetail apex="x" onBack={() => {}} />)
    await waitFor(() => screen.getByText('Flow'))
    fireEvent.click(screen.getByText('Flow'))
    expect(screen.getByText(/waiting for activity/i)).toBeInTheDocument()
  })
})
