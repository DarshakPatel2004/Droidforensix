import { useState, useCallback, useMemo } from 'react'
import { UiModeContext, UI_MODES, readUiMode, writeUiMode } from './uiMode'

export default function UiModeProvider({ children }) {
  const [mode, setModeState] = useState(readUiMode)

  const setMode = useCallback((next) => {
    if (!UI_MODES.includes(next)) return
    setModeState(next)
    writeUiMode(next)
  }, [])

  const value = useMemo(() => ({ mode, setMode }), [mode, setMode])
  return <UiModeContext.Provider value={value}>{children}</UiModeContext.Provider>
}
