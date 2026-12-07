import { useMemo } from 'react'
import { useSampleData } from './useSampleData'
import { simpleRisk, confidenceLevel, familyInfo, summarySentence } from '../utils/simpleMode'

// One small request (threat-summary), not the multi-MB full result. Fetches only once the analysis is done.
export function useSimpleSummary(sampleId, ready) {
  const { data, loading, error } = useSampleData(
    sampleId,
    `/api/sample/${encodeURIComponent(sampleId)}/threat-summary`,
    { immediate: Boolean(ready) },
  )

  const view = useMemo(() => {
    if (!data) return null
    return {
      risk: simpleRisk(data),
      confidence: confidenceLevel({
        scored: data.scored,
        method: data.assessment_method,
        confidence: data.assessment_confidence,
        needsManualReview: data.needs_manual_review,
      }),
      family: familyInfo(data),
      summary: summarySentence(data),
      scored: Boolean(data.scored),
      serverCount: Number(data.c2_count) || 0,
    }
  }, [data])

  return { view, loading, error }
}
