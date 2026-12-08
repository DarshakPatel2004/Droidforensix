import { describe, it, expect } from 'vitest'
import { simpleRisk, confidenceLevel, familyInfo, summarySentence, countLabel, RISK_LEVELS } from '../src/utils/simpleMode'

describe('simpleRisk', () => {
  it.each([
    ['low', 'safe'],
    ['medium', 'suspicious'],
    ['high', 'dangerous'],
    ['critical', 'dangerous'],
  ])('maps scored %s to %s', (severity, key) => {
    expect(simpleRisk({ scored: true, severity }).key).toBe(key)
  })

  it('never says Safe for an unscored sample, whatever the severity says', () => {
    expect(simpleRisk({ scored: false, severity: 'low' }).key).toBe('unchecked')
    expect(simpleRisk({ scored: false, severity: 'critical' }).key).toBe('unchecked')
    expect(simpleRisk({ severity: 'low' }).key).toBe('unchecked')
  })

  it('treats an unknown or missing severity as unchecked', () => {
    expect(simpleRisk({ scored: true, severity: 'unknown' }).key).toBe('unchecked')
    expect(simpleRisk({ scored: true }).key).toBe('unchecked')
    expect(simpleRisk().key).toBe('unchecked')
  })
})

describe('confidenceLevel', () => {
  const dangerousStrong = { scored: true, method: 'llm', needsManualReview: false, risk: 'dangerous', familyStrong: true }

  it('uses 0.8 and 0.5 as the band edges', () => {
    expect(confidenceLevel({ ...dangerousStrong, confidence: 0.8 })).toBe('High')
    expect(confidenceLevel({ ...dangerousStrong, confidence: 0.79 })).toBe('Medium')
    expect(confidenceLevel({ ...dangerousStrong, confidence: 0.5 })).toBe('Medium')
    expect(confidenceLevel({ ...dangerousStrong, confidence: 0.49 })).toBe('Low')
    expect(confidenceLevel({ ...dangerousStrong, confidence: 0 })).toBe('Low')
  })

  it('needs a strong family match on a flagged result to reach High', () => {
    for (const risk of ['suspicious', 'dangerous']) {
      expect(confidenceLevel({ ...dangerousStrong, risk, confidence: 0.95 })).toBe('High')
      expect(confidenceLevel({ ...dangerousStrong, risk, familyStrong: false, confidence: 0.95 })).toBe('Medium')
    }
  })

  it('never reaches High on a Safe result', () => {
    expect(confidenceLevel({ ...dangerousStrong, risk: 'safe', familyStrong: false, confidence: 0.95 })).toBe('Medium')
  })

  it('reads Low when a strong family match conflicts with a Safe result', () => {
    expect(confidenceLevel({ ...dangerousStrong, risk: 'safe', familyStrong: true, confidence: 0.95 })).toBe('Low')
  })

  it('caps a heuristic method at Medium but leaves lower bands alone', () => {
    expect(confidenceLevel({ ...dangerousStrong, method: 'heuristic_benign_skip', confidence: 0.9 })).toBe('Medium')
    expect(confidenceLevel({ ...dangerousStrong, method: 'heuristic_c2', confidence: 0.6 })).toBe('Medium')
    expect(confidenceLevel({ ...dangerousStrong, method: 'heuristic_c2', confidence: 0.3 })).toBe('Low')
  })

  it('caps a manual-review flag at Low', () => {
    expect(confidenceLevel({ ...dangerousStrong, confidence: 0.95, needsManualReview: true })).toBe('Low')
  })

  it('returns null when unscored', () => {
    expect(confidenceLevel({ scored: false, confidence: 0.95 })).toBeNull()
    expect(confidenceLevel()).toBeNull()
  })

  it('treats a missing or non-numeric confidence as Low', () => {
    expect(confidenceLevel({ ...dangerousStrong })).toBe('Low')
    expect(confidenceLevel({ ...dangerousStrong, confidence: null })).toBe('Low')
    expect(confidenceLevel({ ...dangerousStrong, confidence: 'x' })).toBe('Low')
  })
})

describe('familyInfo', () => {
  it('returns no name for unknown, missing or method none', () => {
    expect(familyInfo({ family: 'unknown', confidence: 0.9, method: 'signature_v3' }).name).toBeNull()
    expect(familyInfo({ family: 'FluBot', confidence: 0.9, method: 'none' }).name).toBeNull()
    expect(familyInfo({}).name).toBeNull()
    expect(familyInfo().name).toBeNull()
  })

  it('caps the weaker attribution layers at Medium', () => {
    expect(familyInfo({ family: 'FluBot', confidence: 0.95, method: 'llm' }).level).toBe('Medium')
    expect(familyInfo({ family: 'FluBot', confidence: 0.95, method: 'knowledge_base_fallback' }).level).toBe('Medium')
    expect(familyInfo({ family: 'FluBot', confidence: 0.95, method: 'signature_v3' }).level).toBe('High')
    expect(familyInfo({ family: 'FluBot', confidence: 0.3, method: 'llm' }).level).toBe('Low')
  })

  it('counts only deterministic, high-confidence layers as a strong match', () => {
    const strong = (method, confidence = 0.9) => familyInfo({ family: 'FluBot', confidence, method }).strong
    expect(strong('signature_v3')).toBe(true)
    expect(strong('ground_truth')).toBe(true)
    expect(strong('known_bad_cert')).toBe(true)
    expect(strong('knowledge_base')).toBe(false) // in-sample: mined from the ground truth it is scored on
    expect(strong('llm')).toBe(false)
    expect(strong('signature_v3', 0.79)).toBe(false)
    expect(familyInfo({ family: 'unknown', confidence: 0.9, method: 'signature_v3' }).strong).toBe(false)
    expect(familyInfo().strong).toBe(false)
  })
})

describe('summarySentence', () => {
  it('has fixed text for safe and unchecked', () => {
    expect(summarySentence({ scored: true, severity: 'low', c2_count: 5 })).toBe("Our automated checks found no signs of harmful behavior in this app file. That does not prove it is safe.")
    expect(summarySentence({ scored: false, severity: 'low' })).toBe("We couldn't finish checking this app file, so there is no result yet.")
  })

  it('fills counts for suspicious and dangerous, with correct plurals', () => {
    expect(summarySentence({ scored: true, severity: 'high', c2_count: 2, payloads_count: 1, chains_count: 3 })).toBe(
      'This app file contains 2 possible suspicious server addresses, hides 1 piece of extra code and shows 3 suspicious behavior patterns.',
    )
    expect(summarySentence({ scored: true, severity: 'medium', c2_count: 1 })).toBe('This app file contains 1 possible suspicious server address.')
    expect(summarySentence({ scored: true, severity: 'medium', payloads_count: 2, chains_count: 1 })).toBe(
      'This app file hides 2 pieces of extra code and shows 1 suspicious behavior pattern.',
    )
  })

  it('does not state a capped count as exact', () => {
    expect(summarySentence({ scored: true, severity: 'high', c2_count: 99, payloads_count: 100, chains_count: 500 })).toBe(
      'This app file contains 99 possible suspicious server addresses, hides more than 100 pieces of extra code and shows more than 100 suspicious behavior patterns.',
    )
    expect(countLabel(99)).toBe('99')
    expect(countLabel(100)).toBe('100+')
    expect(countLabel(500)).toBe('100+')
  })

  it('falls back to a generic line when no counts apply, and ignores bad counts', () => {
    const generic = 'This app file has traits that look risky, but nothing specific stood out.'
    expect(summarySentence({ scored: true, severity: 'critical' })).toBe(generic)
    expect(summarySentence({ scored: true, severity: 'critical', c2_count: -1, payloads_count: 'x', chains_count: null })).toBe(generic)
  })
})

describe('RISK_LEVELS', () => {
  it('has a next-step line for every level', () => {
    for (const level of Object.values(RISK_LEVELS)) expect(level.nextStep.length).toBeGreaterThan(10)
  })
})
