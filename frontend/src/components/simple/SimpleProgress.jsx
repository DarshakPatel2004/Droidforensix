import './SimpleMode.css'

function etaText(eta) {
  if (!Number.isFinite(eta) || eta <= 0) return 'This usually takes a minute or two.'
  return `About ${Math.max(1, Math.ceil(eta / 60))} min left.`
}

export default function SimpleProgress({ progress, eta }) {
  const percent = Math.max(0, Math.min(100, Math.round(Number(progress) || 0)))
  return (
    <section className="simple-progress card" aria-label="Checking your app file">
      <h2 className="simple-heading">Checking your app file…</h2>
      <div
        className="simple-progress-track"
        role="progressbar"
        aria-label="Check progress"
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={percent}
      >
        <div className="simple-progress-bar" style={{ width: `${percent}%` }} />
      </div>
      <p className="text-lg">{percent}% done. {etaText(eta)}</p>
      <p className="text-sm text-muted">You can leave this page open. The result appears here when it is ready.</p>
    </section>
  )
}
