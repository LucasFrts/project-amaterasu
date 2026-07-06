import { describe, it, expect } from 'vitest'
import { formatRunStatus } from './runStatus'

describe('formatRunStatus', () => {
  it('done with unhunted shows counts, never bare Done', () => {
    expect(formatRunStatus({ done: true, hunted: 27, total: 692, unhunted: 651 }))
      .toBe('Done (27/692 hunted, 651 unhunted)')
    expect(formatRunStatus({ done: true, hunted: 692, total: 692, unhunted: 0 }))
      .toBe('Done')
  })

  it('not done is Running', () => {
    expect(formatRunStatus({ done: false, hunted: 5, total: 692, unhunted: 100 }))
      .toBe('Running')
  })
})
