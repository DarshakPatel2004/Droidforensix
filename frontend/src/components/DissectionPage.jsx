import { useState, useEffect } from 'react'
import './AnalysisView.css'
import SmartDissection from './SmartDissection'
import ClassSourceViewer from './ClassSourceViewer'
import { DissectionSummaryTab } from './DissectionSummaryTab'
import ManifestView from './ManifestView'
import PermissionsTab from './tabs/PermissionsTab'
import StateMessage from './ui/StateMessage'
import { nextTabId } from './ui/tabKeys'

const VIEWS = [
  { id: 'classes', label: 'Classes' },
  { id: 'summary', label: 'Summary' },
  { id: 'manifest', label: 'Manifest' },
  { id: 'permissions', label: 'Permissions' },
]

export default function DissectionPage({ sample, apiUrl }) {
  const [selectedClass, setSelectedClass] = useState(null)
  const [showSource, setShowSource] = useState(false)
  const [view, setView] = useState('classes')

  const sampleId = sample?.sampleId || sample?.sha256 || sample?.uploadId

  // Reset overlay state when the active sample changes so the previous
  // source view is not left open for a different sample.
  useEffect(() => {
    /* eslint-disable react-hooks/set-state-in-effect */
    setSelectedClass(null)
    setShowSource(false)
    /* eslint-enable react-hooks/set-state-in-effect */
  }, [sampleId])

  if (!sampleId) {
    return (
      <StateMessage tone="empty" title="Select a sample to view code dissection." />
    )
  }

  const handleTabKeyDown = (event) => {
    const nextId = nextTabId(VIEWS.map((v) => v.id), view, event.key)
    if (!nextId) return
    event.preventDefault()
    setView(nextId)
    event.currentTarget.querySelector(`[data-tab-id="${nextId}"]`)?.focus()
  }

  return (
    <div
      className="dissection-page"
      style={{ position: 'relative', minHeight: '400px' }}
      role="tabpanel"
      id="investigation-panel"
      aria-labelledby={`investigation-tab-${view}`}
    >
      <div className="result-tabs" role="tablist" aria-label="Investigation views" onKeyDown={handleTabKeyDown}>
        {VIEWS.map((v) => (
          <button
            key={v.id}
            id={`investigation-tab-${v.id}`}
            data-tab-id={v.id}
            role="tab"
            aria-selected={view === v.id}
            aria-controls="investigation-panel"
            tabIndex={view === v.id ? 0 : -1}
            className={`tab-button ${view === v.id ? 'active' : ''}`}
            onClick={() => setView(v.id)}
          >
            {v.label}
          </button>
        ))}
      </div>
      {view === 'classes' && (
        <SmartDissection
          sample={sample}
          apiUrl={apiUrl}
          onSelectClass={(name) => {
            setSelectedClass(name)
            setShowSource(true)
          }}
        />
      )}
      {view === 'summary' && <DissectionSummaryTab sampleId={sampleId} apiUrl={apiUrl} />}
      {view === 'manifest' && <ManifestView sample={sample} apiUrl={apiUrl} />}
      {view === 'permissions' && <PermissionsTab sampleId={sampleId} apiUrl={apiUrl} />}
      {showSource && (
        <div className="source-overlay">
          <div className="source-overlay-header">
            <h4 className="source-class-name text-mono">{selectedClass}</h4>
            <button
              className="source-close-button"
              onClick={() => {
                setShowSource(false)
                setSelectedClass(null)
              }}
              aria-label="Close source view"
            >
              Close
            </button>
          </div>
          <div className="source-overlay-content">
            <ClassSourceViewer
              sampleId={sampleId}
              className={selectedClass}
              apiUrl={apiUrl}
            />
          </div>
        </div>
      )}
    </div>
  )
}
