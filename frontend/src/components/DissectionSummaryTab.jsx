import { memo, useEffect, useState } from 'react'
import './AnalysisView.css'

/**
 * Dissection Summary Tab — real-time LLM threat assessment from dissection data
 * FIXED: Sanitizes response to prevent "Objects are not valid as React child" error
 */
export const DissectionSummaryTab = memo(({ sampleId, apiUrl }) => {
  const [summary, setSummary] = useState(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState(null)
  const [retryNonce, setRetryNonce] = useState(0)

  useEffect(() => {
    if (!sampleId) return
    let cancelled = false

    const fetchSummary = async () => {
      try {
        setLoading(true)
        setError(null)
        const res = await fetch(`${apiUrl}/api/sample/${sampleId}/dissection/summary`)
        if (!res.ok) {
          const errData = await res.json().catch(() => ({}))
          throw new Error(errData.detail || `HTTP ${res.status}`)
        }
        const data = await res.json()
        if (!cancelled) {
          // Backend (_format_behavior_item / _format_c2_item in step7) already
          // normalizes list entries to strings. Re-sanitizing here caused
          // drift (e.g. {"value":"x.com","indicator_type":"domain"} rendered
          // as just "domain"). Only guarantee that primitives are strings so
          // React can't choke on accidental objects.
          const asStringArray = (items) => (
            Array.isArray(items)
              ? items.filter(b => b != null).map(b => typeof b === 'string' ? b : (b.value || b.text || String(b)))
              : []
          )
          const sanitized = {
            ...data,
            summary: typeof data?.summary === 'string' ? data.summary : 'No summary available.',
            threat_level: typeof data?.threat_level === 'string' ? data.threat_level : 'unknown',
            risk_score: typeof data?.risk_score === 'number' ? data.risk_score : 0,
            status: data?.status,
            key_behaviors: asStringArray(data?.key_behaviors),
            suspicious_methods: Array.isArray(data?.suspicious_methods)
              ? data.suspicious_methods.filter(m => m != null)
              : [],
            c2_indicators: asStringArray(data?.c2_indicators),
            recommended_focus: Array.isArray(data?.recommended_focus)
              ? data.recommended_focus.filter(r => typeof r === 'string').map(r => r)
              : [],
          }
          setSummary(sanitized)
        }
      } catch (err) {
        if (!cancelled) setError(err.message)
      } finally {
        if (!cancelled) setLoading(false)
      }
    }

    fetchSummary()
    return () => { cancelled = true }
  }, [sampleId, apiUrl, retryNonce])

  if (loading) {
    return (
      <div className="tab-panel text-center p-10">
        <div className="analysis-loading-spinner" />
        <p className="mt-3 text-muted">
          Generating LLM threat assessment from dissection data...
        </p>
      </div>
    )
  }

  if (error) {
    return (
      <div className="tab-panel text-center p-10 text-rose">
        <p>Failed to load dissection summary: {error}</p>
        <button
          className="filter-button filter-cyan mt-3"
          onClick={() => setRetryNonce(n => n + 1)}
        >
          Retry
        </button>
      </div>
    )
  }

  if (!summary || summary.status === 'fallback') {
    return (
        <div className="tab-panel text-center p-10 text-muted">
        <p>{summary?.summary || 'No dissection summary available.'}</p>
      </div>
    )
  }

  const threatColorClass = summary.threat_level
    ? `threat-badge-bg-${summary.threat_level}`
    : 'threat-badge-bg-unknown'

  return (
    <div className="tab-panel">
      {/* Threat Level Badge + Risk Score */}
      <div className="card flex items-center gap-3 flex-wrap">
        <div className={`threat-badge ${threatColorClass}`}>
          {summary.threat_level}
        </div>
        <div>
          <span className="text-sm text-muted">Risk Score: </span>
          <span className="heading-md">{summary.risk_score}/100</span>
        </div>
      </div>

      {/* Summary Narrative */}
      <div className="card">
        <h3 className="heading-sm">Threat Assessment</h3>
        <p className="narrative-text">
          {summary.summary}
        </p>
      </div>

      {/* Key Behaviors */}
      {summary.key_behaviors?.length > 0 && (
        <div className="card">
          <h3 className="heading-sm">
            Key Behaviors ({summary.key_behaviors.length})
          </h3>
          <ul className="detail-list">
            {summary.key_behaviors.map((b, i) => (
              <li key={i}>{b}</li>
            ))}
          </ul>
        </div>
      )}

      {/* Suspicious Methods */}
      {summary.suspicious_methods?.length > 0 && (
        <div className="card">
          <h3 className="heading-sm">
            Suspicious Methods ({summary.suspicious_methods.length})
          </h3>
          <div className="scroll-400">
            {summary.suspicious_methods.slice(0, 15).map((m, i) => (
              <div key={i} className="code-block">
                <div className="code-block-header">
                  {typeof m === 'string'
                    ? m
                    : `${m.class || '?'}.${m.method || m.name || '?'}`}
                </div>
                {typeof m === 'object' && m && typeof m.reason === 'string' && (
                  <div className="code-block-detail">
                    {m.reason}
                  </div>
                )}
              </div>
            ))}
          </div>
          {summary.suspicious_methods.length > 15 && (
            <p className="more-link">… and {summary.suspicious_methods.length - 15} more</p>
          )}
        </div>
      )}

      {/* C2 Indicators */}
      {summary.c2_indicators?.length > 0 && (
        <div className="card">
          <h3 className="heading-sm">
            C2 Indicators ({summary.c2_indicators.length})
          </h3>
          <ul className="detail-list">
            {summary.c2_indicators.map((c, i) => (
              <li key={i} className="c2-indicator">
                {typeof c === 'string' ? c : String(c)}
              </li>
            ))}
          </ul>
        </div>
      )}

      {/* Recommended Focus */}
      {summary.recommended_focus?.length > 0 && (
        <div className="card">
          <h3 className="heading-sm">
            Recommended Focus
          </h3>
          <ul className="detail-list">
            {summary.recommended_focus.map((r, i) => (
              <li key={i}>{typeof r === 'string' ? r : String(r)}</li>
            ))}
          </ul>
        </div>
      )}
    </div>
  )
})

DissectionSummaryTab.displayName = 'DissectionSummaryTab'
