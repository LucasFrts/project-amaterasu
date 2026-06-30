import { render, screen, fireEvent, waitFor } from '@testing-library/react'
import { describe, it, expect, vi } from 'vitest'
import SteerForm from './SteerForm'

describe('SteerForm', () => {
  it('submits the prefilled host + entered vuln_class', async () => {
    const onSubmit = vi.fn().mockResolvedValue({ id: 'd0', status: 'pending' })
    render(<SteerForm apex="x" seedHost="api.x" sourceNode="e3" onSubmit={onSubmit} />)
    fireEvent.change(screen.getByPlaceholderText(/vuln class/i), { target: { value: 'ssti' } })
    fireEvent.click(screen.getByRole('button', { name: /steer/i }))
    await waitFor(() => expect(onSubmit).toHaveBeenCalledWith('x',
      expect.objectContaining({ seed_host: 'api.x', vuln_class: 'ssti', source_node: 'e3' })))
    expect(await screen.findByText(/queued/i)).toBeInTheDocument()
  })
})
