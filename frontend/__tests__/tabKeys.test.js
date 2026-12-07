import { describe, it, expect } from 'vitest'
import { nextTabId } from '../src/components/ui/tabKeys'

const TABS = ['classes', 'manifest', 'summary']

describe('nextTabId', () => {
  it.each([
    ['classes', 'ArrowRight', 'manifest'],
    ['manifest', 'ArrowRight', 'summary'],
    ['summary', 'ArrowRight', 'classes'], // wraps forward
    ['classes', 'ArrowLeft', 'summary'], // wraps backward
    ['manifest', 'ArrowLeft', 'classes'],
  ])('from %s with %s goes to %s', (current, key, expected) => {
    expect(nextTabId(TABS, current, key)).toBe(expected)
  })

  it('ignores keys that are not arrows', () => {
    expect(nextTabId(TABS, 'classes', 'Enter')).toBeNull()
  })

  it('returns null when there are no tabs', () => {
    expect(nextTabId([], 'classes', 'ArrowRight')).toBeNull()
  })
})
