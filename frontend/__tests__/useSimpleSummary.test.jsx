import { describe, test, expect, vi, beforeEach } from 'vitest'
import { renderHook } from '@testing-library/react'
import { useSimpleSummary } from '../src/hooks/useSimpleSummary'
import { useSampleData } from '../src/hooks/useSampleData'

vi.mock('../src/hooks/useSampleData', () => ({ useSampleData: vi.fn() }))

const SUMMARY = {
  scored: true,
  severity: 'high',
  assessment_method: 'llm',
  assessment_confidence: 0.9,
  needs_manual_review: false,
  c2_count: 2,
  payloads_count: 0,
  chains_count: 0,
  // The stored family, which is stale for some samples.
  family: 'unknown',
  confidence: 0,
}

function respond({ summary = { data: SUMMARY, loading: false, error: null }, family = { data: null, loading: false, error: null } }) {
  useSampleData.mockImplementation((id, endpoint) => (endpoint.endsWith('/family') ? family : summary))
}

describe('useSimpleSummary', () => {
  beforeEach(() => { vi.clearAllMocks() })

  test('takes the family from /family, not from the stored threat-summary value', () => {
    respond({ family: { data: { family: 'Jiagu', confidence: 0.85, method: 'llm' }, loading: false, error: null } })
    const { result } = renderHook(() => useSimpleSummary('abc', true))
    expect(result.current.view.family).toEqual({ name: 'Jiagu', level: 'Medium' })
    expect(result.current.view.risk.key).toBe('dangerous')
  })

  test('a failed /family request reads as Not identified, not as the stored family', () => {
    respond({ summary: { data: { ...SUMMARY, family: 'FluBot', confidence: 0.95 }, loading: false, error: null }, family: { data: null, loading: false, error: new Error('x') } })
    const { result } = renderHook(() => useSimpleSummary('abc', true))
    expect(result.current.view.family.name).toBeNull()
  })

  test('is loading until both requests finish', () => {
    respond({ family: { data: null, loading: true, error: null } })
    expect(renderHook(() => useSimpleSummary('abc', true)).result.current.loading).toBe(true)
  })

  test('requests nothing until the analysis is done', () => {
    respond({})
    renderHook(() => useSimpleSummary('abc', false))
    for (const call of useSampleData.mock.calls) expect(call[2]).toEqual({ immediate: false })
  })

  test('has no view before the summary arrives', () => {
    respond({ summary: { data: null, loading: true, error: null } })
    expect(renderHook(() => useSimpleSummary('abc', true)).result.current.view).toBeNull()
  })
})
