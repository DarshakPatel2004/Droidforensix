import { describe, it, expect } from 'vitest'
import { riskLevelBadgeClass } from '../src/utils/riskLevel'

describe('riskLevelBadgeClass', () => {
  it.each([
    ['critical', 'badge-rose'],
    ['high', 'badge-rose'],
    ['medium', 'badge-amber'],
    ['low', 'badge-emerald'],
    ['none', 'badge-slate'],
  ])('maps %s to %s', (level, expected) => {
    expect(riskLevelBadgeClass(level)).toBe(expected)
  })

  it('falls back to slate for unknown or missing levels', () => {
    expect(riskLevelBadgeClass('bogus')).toBe('badge-slate')
    expect(riskLevelBadgeClass(undefined)).toBe('badge-slate')
  })
})
