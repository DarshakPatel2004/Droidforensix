import { createContext, useContext } from 'react'

// Simple/Advanced mode. Saved in this browser only; Simple is the default for a first visit.
export const UI_MODE_KEY = 'droidforensix:ui-mode'
export const UI_MODES = ['simple', 'advanced']
export const DEFAULT_UI_MODE = 'simple'

let warnedAboutStorage = false
function warnOnce(message, err) {
  if (warnedAboutStorage) return
  warnedAboutStorage = true
  console.warn(message, err)
}

export function readUiMode() {
  try {
    const saved = localStorage.getItem(UI_MODE_KEY)
    return UI_MODES.includes(saved) ? saved : DEFAULT_UI_MODE
  } catch (err) {
    warnOnce('Could not read the saved view mode; using Simple.', err)
    return DEFAULT_UI_MODE
  }
}

export function writeUiMode(mode) {
  try {
    localStorage.setItem(UI_MODE_KEY, mode)
  } catch (err) {
    warnOnce('Could not save the view mode; it will reset on reload.', err)
  }
}

export const UiModeContext = createContext({ mode: DEFAULT_UI_MODE, setMode: () => {} })

export function useUiMode() {
  return useContext(UiModeContext)
}
