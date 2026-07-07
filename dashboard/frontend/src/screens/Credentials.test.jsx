import { render, screen, waitFor } from '@testing-library/react'
import { describe, it, expect, vi } from 'vitest'
import Credentials from './Credentials'

vi.mock('../api', () => ({
  fetchCredentials: vi.fn(() => Promise.resolve({ users: [
    { label: 'A', username: 'userA', password: 'pw1', note: 'main' },
    { label: 'B', username: 'userB', password: 'pw2', note: 'alt' },
  ] })),
  saveCredentials: vi.fn((apex, c) => Promise.resolve(c)),
}))

describe('Credentials', () => {
  it('renders the users from the store', async () => {
    render(<Credentials apex="t.com" />)
    await waitFor(() => expect(screen.getByDisplayValue('userA')).toBeInTheDocument())
    expect(screen.getByDisplayValue('userB')).toBeInTheDocument()
  })
})
