import './ModeToggle.css'
import { useUiMode } from '../state/uiMode'

const OPTIONS = [
  { id: 'simple', label: 'Simple' },
  { id: 'advanced', label: 'Advanced' },
]

export default function ModeToggle() {
  const { mode, setMode } = useUiMode()
  return (
    <div className="mode-toggle" role="group" aria-label="View mode">
      {OPTIONS.map((option) => (
        <button
          key={option.id}
          type="button"
          className={`mode-toggle-option ${mode === option.id ? 'is-active' : ''}`}
          aria-pressed={mode === option.id}
          onClick={() => setMode(option.id)}
        >
          {option.label}
        </button>
      ))}
    </div>
  )
}
