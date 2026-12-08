import { useMemo } from 'react'
import { useSampleData } from './useSampleData'
import { simpleRisk, confidenceLevel, familyInfo, summarySentence } from '../utils/simpleMode'

// Two small requests, not the multi-MB full result. Both wait until the analysis is done.
// The family comes from /family (the source the Advanced header uses), not from threat-summary,
// whose stored family disagreed with it on 13 of 114 local samples.
export function useSimpleSummary(sampleId, ready) {
  const id = encodeURIComponent(sampleId)
  const summary = useSampleData(sampleId, `/api/sample/${id}/threat-summary`, { immediate: Boolean(ready) })
  const family = useSampleData(sampleId, `/api/sample/${id}/family`, { immediate: Boolean(ready) })

  const data = summary.data
  const view = useMemo(() => {
    if (!data) return null
    const risk = simpleRisk(data)
    // A failed /family request means "not identified", never a guess from the stored value.
    const familyView = familyInfo(family.data || {})
    return {
      risk,
      confidence: confidenceLevel({
        scored: data.scored,
        method: data.assessment_method,
        confidence: data.assessment_confidence,
        needsManualReview: data.needs_manual_review,
        risk: risk.key,
        familyStrong: familyView.strong,
      }),
      family: familyView,
      summary: summarySentence(data),
      scored: Boolean(data.scored),
      serverCount: Number(data.c2_count) || 0,
    }
  }, [data, family.data])

  return { view, loading: summary.loading || family.loading, error: summary.error }
}
