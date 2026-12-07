import { useState, useEffect } from 'react'

const PROTECTION_STYLES = {
  dangerous: { color: 'var(--accent-rose)', bg: 'rgba(244,63,94,0.1)' },
  signature: { color: 'var(--accent-amber)', bg: 'rgba(245,158,11,0.1)' },
  normal: { color: 'var(--accent-emerald)', bg: 'rgba(16,185,129,0.1)' },
  unknown: { color: 'var(--text-muted)', bg: 'var(--bg-surface)' },
}

// Why each protection level is shown the way it is. The level is a risk category from Android's
// protection-level metadata, not a malware verdict.
const WHY_FLAGGED = {
  dangerous: 'Dangerous: gives access to private data or device features. Android asks the user to approve it at runtime.',
  signature: 'Signature: granted only to apps signed with the same key as the declaring app or the system.',
  normal: 'Normal: low risk. Granted at install without asking the user.',
  unknown: 'No protection level found in the permission metadata.',
}

export default function PermissionsTab({ sampleId, apiUrl }) {
  const [data, setData] = useState(null)
  const [loading, setLoading] = useState(true)
  const [filter, setFilter] = useState('all')
  const [fetchError, setFetchError] = useState(null)

  useEffect(() => {
    if (!sampleId) return
    // Ignore responses for a sample the user has already switched away from.
    let cancelled = false
    fetch(`${apiUrl}/api/sample/${sampleId}/dissection/permissions`)
      .then(r => r.ok ? r.json() : Promise.reject(`HTTP ${r.status}`))
      .then(d => { if (!cancelled) { setFetchError(null); setData(d.permissions); setLoading(false) } })
      .catch(e => { if (!cancelled) { setFetchError(typeof e === 'string' ? e : e.message); setLoading(false) } })
    return () => { cancelled = true }
  }, [sampleId, apiUrl])

  if (loading) return <div className="empty-state">Loading permissions...</div>
  if (fetchError) return <div className="empty-state">Failed to load permissions: {fetchError}</div>
  if (!data?.length) return <div className="empty-state">No permissions declared</div>

  const groups = { dangerous: [], signature: [], normal: [], other: [] }
  data.forEach(p => {
    const level = p.protection_level || 'normal'
    if (groups[level]) groups[level].push(p)
    else groups.other.push(p)
  })

  const filtered = filter === 'all' ? data : groups[filter] || []

  const tableStyle = {
    width: '100%', borderCollapse: 'collapse', fontSize: 12,
  }
  const thStyle = {
    textAlign: 'left', padding: '8px 10px', fontSize: 10, fontWeight: 700,
    textTransform: 'uppercase', letterSpacing: '0.08em', color: 'var(--text-muted)',
    borderBottom: '1px solid var(--border-color)', whiteSpace: 'nowrap',
    background: 'var(--bg-secondary)',
  }
  const tdStyle = {
    padding: '8px 10px', borderBottom: '1px solid var(--border-color)',
    verticalAlign: 'top', color: 'var(--text-secondary)',
  }

  return (
    <div>
      <div style={{ display: 'flex', gap: 8, marginBottom: 16, flexWrap: 'wrap', alignItems: 'center' }}>
        {[
          { id: 'all', label: `All (${data.length})` },
          { id: 'dangerous', label: `Dangerous (${groups.dangerous.length})` },
          { id: 'signature', label: `Signature (${groups.signature.length})` },
          { id: 'normal', label: `Normal (${groups.normal.length})` },
        ].map(g => (
          <button key={g.id} onClick={() => setFilter(g.id)} style={{
            padding: '6px 14px', borderRadius: 6, border: 'none', cursor: 'pointer',
            fontSize: 12, fontWeight: 600,
            background: filter === g.id ? 'var(--accent-cyan)' : 'var(--bg-surface)',
            color: filter === g.id ? '#fff' : 'var(--text-secondary)',
          }}>{g.label}</button>
        ))}
        <span style={{ marginLeft: 'auto', fontSize: 11, color: 'var(--text-muted)' }}>
          Showing {filtered.length} of {data.length} permissions
        </span>
      </div>

      <p style={{ margin: '0 0 12px', fontSize: 12, color: 'var(--text-muted)' }}>
        Red rows are the dangerous protection level. This is a risk category from the permission metadata, not a malware verdict.
      </p>

      <div style={{ overflowX: 'auto' }}>
        <table style={tableStyle}>
          <thead>
            <tr>
              <th style={thStyle}>Permission</th>
              <th style={thStyle}>Type</th>
              <th style={thStyle}>Protection Level</th>
              <th style={thStyle}>Label</th>
              <th style={thStyle}>Description</th>
              <th style={thStyle}>Why flagged</th>
              <th style={thStyle}>AOSP</th>
            </tr>
          </thead>
          <tbody>
            {filtered.map((p, i) => {
              const level = p.protection_level || 'normal'
              const style = PROTECTION_STYLES[level] || PROTECTION_STYLES.unknown
              return (
                <tr key={i} style={{ background: level === 'dangerous' ? 'rgba(244,63,94,0.08)' : i % 2 === 0 ? 'transparent' : 'var(--bg-secondary)' }}>
                  <td style={{ ...tdStyle, fontFamily: "'JetBrains Mono', monospace", fontSize: 11, color: 'var(--text-primary)' }}>
                    {p.name}
                  </td>
                  <td style={tdStyle}>
                    <span style={{
                      padding: '1px 6px', borderRadius: 3, fontSize: 9, fontWeight: 600,
                      background: 'var(--bg-surface)', color: 'var(--text-muted)',
                      border: '1px solid var(--border-color)',
                    }}>
                      {p.type === 'declared_permission' ? 'declared' : 'uses'}
                    </span>
                  </td>
                  <td style={tdStyle}>
                    <span className="badge" style={{ background: style.bg, color: style.color }}>
                      {level}
                    </span>
                  </td>
                  <td style={tdStyle}>{p.label || '—'}</td>
                  <td style={tdStyle}>{p.description || '—'}</td>
                  <td style={{ ...tdStyle, color: level === 'dangerous' ? 'var(--accent-rose)' : tdStyle.color }}>
                    {WHY_FLAGGED[level] || WHY_FLAGGED.unknown}
                  </td>
                  <td style={{ ...tdStyle, whiteSpace: 'nowrap' }}>
                    <span style={{ color: p.is_aosp ? 'var(--accent-emerald)' : 'var(--text-muted)' }}>
                      {p.is_aosp ? '✓' : '—'}
                    </span>
                  </td>
                </tr>
              )
            })}
          </tbody>
        </table>
      </div>
    </div>
  )
}
