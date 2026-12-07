import './SimpleMode.css'
import Icon from '../ui/Icon'
import FactStrip from '../ui/FactStrip'
import { CAVEAT_LINE, countLabel } from '../../utils/simpleMode'

const RISK_ICON = { safe: 'check', suspicious: 'alert', dangerous: 'error', unchecked: 'help' }

export default function SimpleResult({ view, fileName }) {
  const { risk, confidence, family, summary, scored, serverCount } = view
  // A Safe result next to a malware type or a suspicious-server count reads as a contradiction:
  // attribution can match a packer family, and static server flags appear on 16 of 39 local Safe results.
  const flagged = risk.key === 'suspicious' || risk.key === 'dangerous'
  const facts = scored
    ? [
        { label: 'Confidence', value: confidence },
        ...(flagged
          ? [
              { label: 'Known malware type', value: family.name ? `${family.name} (${family.level} confidence)` : 'Not identified' },
              { label: 'Suspicious servers and fingerprints', value: countLabel(serverCount) },
            ]
          : []),
      ]
    : []

  return (
    <section className="simple-result card" aria-labelledby="simple-risk-label">
      {fileName && <p className="simple-file text-sm text-muted">{fileName}</p>}
      <div className={`simple-risk is-${risk.key}`}>
        <Icon name={RISK_ICON[risk.key]} size={28} />
        <h2 id="simple-risk-label" className={`simple-heading tone-${risk.tone}`}>{risk.label}</h2>
      </div>
      <p className="simple-summary text-lg">{summary}</p>
      {facts.length > 0 && <FactStrip facts={facts} />}
      <div className="simple-next">
        <p className="section-title">What to do next</p>
        <p className="text-lg">{risk.nextStep}</p>
      </div>
      <p className="simple-caveat text-sm text-muted">{CAVEAT_LINE}</p>
    </section>
  )
}
