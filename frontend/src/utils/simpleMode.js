// Simple-mode logic: severity -> Risk level, confidence level, and the fixed copy.
// Decisions: docs/wayfinder/decisions.md. Inputs come from GET /api/sample/{id}/threat-summary.

export const CAVEAT_LINE = 'This is an automated estimate. Treat it as a starting point, not a final answer.'

export const RISK_LEVELS = {
  safe: {
    key: 'safe',
    // Not "Safe": the checks are static, and on local data 37 of 101 known-malware samples scored low with no evidence found.
    label: 'No threats found',
    tone: 'low',
    nextStep: "This doesn't clear the app. Only keep apps from sources you trust, and ask someone who knows security if you're unsure.",
  },
  suspicious: {
    key: 'suspicious',
    label: 'Suspicious',
    tone: 'medium',
    nextStep: "Don't rely on it for sensitive data. Ask someone who knows security to review it.",
  },
  dangerous: {
    key: 'dangerous',
    label: 'Dangerous',
    tone: 'high',
    nextStep: "Don't install or open it. If it's already on a device, remove it and tell your IT or security contact.",
  },
  // Never "Safe": a sample the pipeline did not score looks benign in the raw API (severity low, score 0).
  unchecked: {
    key: 'unchecked',
    label: "Couldn't be checked",
    tone: 'none',
    nextStep: 'Try the upload again. If it keeps failing, ask someone who knows security.',
  },
}

const SEVERITY_TO_RISK = { low: 'safe', medium: 'suspicious', high: 'dangerous', critical: 'dangerous' }

export function simpleRisk({ scored, severity } = {}) {
  if (!scored) return RISK_LEVELS.unchecked
  return RISK_LEVELS[SEVERITY_TO_RISK[severity]] || RISK_LEVELS.unchecked
}

const HIGH_AT = 0.8
const MEDIUM_AT = 0.5

function bandOf(confidence) {
  const c = Number(confidence)
  if (!Number.isFinite(c)) return 'Low'
  if (c >= HIGH_AT) return 'High'
  if (c >= MEDIUM_AT) return 'Medium'
  return 'Low'
}

// A heuristic_* method caps the level at Medium. A manual-review flag caps it at Low.
// The assessment's own confidence is self-reported and uncalibrated (it read High on 84 of 114 real results),
// so High also needs independent support: a strong family match on a flagged result.
// A strong family match on a Safe result is a conflict between two signals, so it reads Low.
export function confidenceLevel({ scored, method, confidence, needsManualReview, risk, familyStrong } = {}) {
  if (!scored) return null
  if (needsManualReview) return 'Low'
  if (risk === 'safe' && familyStrong) return 'Low'
  const band = bandOf(confidence)
  if (band !== 'High') return band
  if (String(method || '').startsWith('heuristic_')) return 'Medium'
  const flagged = risk === 'suspicious' || risk === 'dangerous'
  return flagged && familyStrong ? 'High' : 'Medium'
}

// Weaker attribution layers cap at Medium; "none" means nothing was identified.
const WEAK_FAMILY_METHODS = new Set(['llm', 'knowledge_base_fallback'])
// Not knowledge_base: it is mined from the same ground truth it is scored against, so it is in-sample.
const STRONG_FAMILY_METHODS = new Set(['ground_truth', 'known_bad_cert', 'signature_v3'])

// Takes the GET /family shape. threat-summary's family is the stored one and can disagree with the Advanced header.
export function familyInfo({ family, confidence, method } = {}) {
  if (!family || family === 'unknown' || method === 'none') return { name: null, level: null, strong: false }
  const band = bandOf(confidence)
  const level = band === 'High' && WEAK_FAMILY_METHODS.has(method) ? 'Medium' : band
  return { name: family, level, strong: STRONG_FAMILY_METHODS.has(method) && band === 'High' }
}

function count(value) {
  const n = Number(value)
  return Number.isFinite(n) && n > 0 ? Math.floor(n) : 0
}

// The pipeline caps some lists (real results show exactly 500), so a big count is not a real count.
const COUNT_CAP = 100

export function countLabel(n) {
  return n >= COUNT_CAP ? `${COUNT_CAP}+` : String(n)
}

function plural(n, one, many) {
  if (n >= COUNT_CAP) return `more than ${COUNT_CAP} ${many}`
  return `${n} ${n === 1 ? one : many}`
}

function joinParts(parts) {
  if (parts.length <= 1) return parts.join('')
  return `${parts.slice(0, -1).join(', ')} and ${parts[parts.length - 1]}`
}

export function summarySentence(summary) {
  const risk = simpleRisk(summary)
  if (risk.key === 'unchecked') return "We couldn't finish checking this app file, so there is no result yet."
  if (risk.key === 'safe') return "Our automated checks found no signs of harmful behavior in this app file. That does not prove it is safe."

  const parts = []
  const servers = count(summary.c2_count)
  const payloads = count(summary.payloads_count)
  const chains = count(summary.chains_count)
  // Static flags, not confirmed command-and-control, so "possible" and not "contacts".
  if (servers) parts.push(`contains ${plural(servers, 'possible suspicious server address', 'possible suspicious server addresses')}`)
  if (payloads) parts.push(`hides ${plural(payloads, 'piece', 'pieces')} of extra code`)
  if (chains) parts.push(`shows ${plural(chains, 'suspicious behavior pattern', 'suspicious behavior patterns')}`)
  if (!parts.length) return 'This app file has traits that look risky, but nothing specific stood out.'
  return `This app file ${joinParts(parts)}.`
}
