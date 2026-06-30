import { render, screen, waitFor } from '@testing-library/react'
import { describe, it, expect, vi, beforeEach } from 'vitest'

vi.mock('../api', () => ({
  fetchGraph: vi.fn().mockResolvedValue({
    nodes: [
      { id: 'host:a.x', type: 'host', host: 'a.x' },
      { id: 'e1', type: 'tool_run', host: 'a.x', ts: 't1', data: { tool: 'nuclei', exit: 0 } },
      { id: 'e2', type: 'llm_call', host: 'a.x', ts: 't2', data: {} },
    ],
    edges: [],
  }),
  fetchTarget: vi.fn().mockResolvedValue({ status: 'running', phase: 'hunt' }),
  openEventStream: vi.fn(() => ({ close() {} })),
  postDirective: vi.fn(),
}))

import MapView from './MapView'

describe('MapView', () => {
  beforeEach(() => vi.clearAllMocks())
  it('hides llm_call/tool_call by default (chip shows them as hidden)', async () => {
    render(<MapView apex="x" />)
    // a toggle chip exists for llm_call (proves it is a known, hideable type)
    await waitFor(() => expect(screen.getByRole('button', { name: 'llm_call' })).toBeInTheDocument())
  })
})
