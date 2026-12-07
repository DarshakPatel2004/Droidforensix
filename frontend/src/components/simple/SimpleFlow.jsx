import './SimpleMode.css'
import StateMessage from '../ui/StateMessage'
import SimpleProgress from './SimpleProgress'
import SimpleResult from './SimpleResult'
import { useSimpleSummary } from '../../hooks/useSimpleSummary'

// Simple mode for a selected sample: error, progress, or the plain result. Upload stays on the shared upload view.
export default function SimpleFlow({ sample, status, analysisState, onRetry, onUploadAnother }) {
  const sampleId = sample.sha256 || sample.sampleId
  const ready = status.status === 'completed'
  const failed = status.status === 'failed' || analysisState.status === 'error'
  const { view, loading, error } = useSimpleSummary(sampleId, ready)

  const again = (
    <div className="simple-actions">
      {failed && onRetry && <button type="button" className="simple-button" onClick={onRetry}>Try again</button>}
      <button type="button" className="simple-button" onClick={onUploadAnother}>Check another app file</button>
    </div>
  )

  if (failed) {
    return (
      <section className="simple-flow">
        <StateMessage
          tone="error"
          title="We couldn't finish checking this app file."
          detail="Nothing was concluded about it. You can try again or check a different file."
        />
        {again}
      </section>
    )
  }
  if (!ready) return <SimpleProgress progress={analysisState.progress} eta={analysisState.eta} />
  if (error) {
    return (
      <section className="simple-flow">
        <StateMessage tone="error" title="We couldn't load the result." detail={error.message} />
        {again}
      </section>
    )
  }
  if (loading || !view) return <StateMessage tone="pending" title="Loading the result…" />

  return (
    <section className="simple-flow">
      <SimpleResult view={view} fileName={sample.fileName} />
      {again}
    </section>
  )
}
