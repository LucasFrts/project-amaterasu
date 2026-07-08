import { describe, it, expect } from 'vitest'
import { consultDiff } from './consultDiff'

describe('consultDiff', () => {
  it('computes confidence delta and next_probe difference', () => {
    const pair = {
      deepseek: { advice: { confidence: 0.6, next_probe: { request: 'GET /a' } } },
      fable: { status: 'ok', advice: { confidence: 0.8, next_probe: { request: 'GET /b' } } },
    }
    const d = consultDiff(pair)
    expect(d.confidenceDelta).toBeCloseTo(0.2)
    expect(d.nextProbeDiffers).toBe(true)
    expect(d.fableStatus).toBe('ok')
  })

  it('handles pending fable (no advice yet)', () => {
    const pair = { deepseek: { advice: { confidence: 0.5 } }, fable: { status: 'pending' } }
    const d = consultDiff(pair)
    expect(d.fableStatus).toBe('pending')
    expect(d.confidenceDelta).toBe(null)
    expect(d.nextProbeDiffers).toBe(false)
  })

  it('same next_probe -> not differing', () => {
    const pair = {
      deepseek: { advice: { next_probe: { request: 'GET /same' } } },
      fable: { status: 'ok', advice: { next_probe: { request: 'GET /same' } } },
    }
    expect(consultDiff(pair).nextProbeDiffers).toBe(false)
  })
})
