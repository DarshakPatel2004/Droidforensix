import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { render, screen, fireEvent } from '@testing-library/react'
import SimpleResult from '../src/components/simple/SimpleResult'
import SimpleFlow from '../src/components/simple/SimpleFlow'
import { RISK_LEVELS, CAVEAT_LINE } from '../src/utils/simpleMode'
import { readUiMode, writeUiMode, UI_MODE_KEY } from '../src/state/uiMode'
import { useSimpleSummary } from '../src/hooks/useSimpleSummary'
import { memoryStorage } from './helpers/memoryStorage'

vi.mock('../src/hooks/useSimpleSummary', () => ({ useSimpleSummary: vi.fn() }))

function viewFor(riskKey, overrides = {}) {
  return {
    risk: RISK_LEVELS[riskKey],
    confidence: 'Medium',
    family: { name: 'FluBot', level: 'High' },
    summary: 'This app file contacts 2 suspicious servers.',
    scored: riskKey !== 'unchecked',
    serverCount: 2,
    ...overrides,
  }
}

describe('SimpleResult', () => {
  test.each([
    ['safe', 'No threats found'],
    ['suspicious', 'Suspicious'],
    ['dangerous', 'Dangerous'],
  ])('%s shows its label, next step and the caveat line', (key, label) => {
    render(<SimpleResult view={viewFor(key)} fileName="app.apk" />)
    expect(screen.getByRole('heading', { name: label })).toBeTruthy()
    expect(screen.getByText(RISK_LEVELS[key].nextStep)).toBeTruthy()
    expect(screen.getByText(CAVEAT_LINE)).toBeTruthy()
    expect(screen.getByText('app.apk')).toBeTruthy()
  })

  test('a scored result shows confidence, malware type and server count', () => {
    render(<SimpleResult view={viewFor('dangerous')} />)
    expect(screen.getByText('Medium')).toBeTruthy()
    expect(screen.getByText('FluBot (High confidence)')).toBeTruthy()
    expect(screen.getByText('Suspicious servers and fingerprints')).toBeTruthy()
    expect(screen.getByText('2')).toBeTruthy()
  })

  test('a Safe result shows neither a malware type nor a server count', () => {
    render(<SimpleResult view={viewFor('safe', { serverCount: 4 })} />)
    expect(screen.queryByText('Known malware type')).toBeNull()
    expect(screen.queryByText(/FluBot/)).toBeNull()
    expect(screen.queryByText('Suspicious servers and fingerprints')).toBeNull()
    expect(screen.getByText('Confidence')).toBeTruthy()
  })

  test('an unidentified family reads "Not identified"', () => {
    render(<SimpleResult view={viewFor('suspicious', { family: { name: null, level: null } })} />)
    expect(screen.getByText('Not identified')).toBeTruthy()
  })

  test('an unchecked result is never Safe and shows no facts', () => {
    render(<SimpleResult view={viewFor('unchecked', { summary: "We couldn't finish checking this app file, so there is no result yet." })} />)
    expect(screen.getByRole('heading', { name: "Couldn't be checked" })).toBeTruthy()
    expect(screen.queryByText('No threats found')).toBeNull()
    expect(screen.queryByText('Confidence')).toBeNull()
    expect(screen.getByText(CAVEAT_LINE)).toBeTruthy()
  })
})

describe('SimpleFlow', () => {
  const sample = { sha256: 'abc', fileName: 'app.apk' }
  const idle = { status: null, progress: 0, eta: null }
  const noSummary = { view: null, loading: false, error: null }

  function renderFlow({ status = { status: 'completed' }, analysis = idle, summary = noSummary, onRetry, onUploadAnother = () => {} } = {}) {
    useSimpleSummary.mockReturnValue(summary)
    return render(<SimpleFlow sample={sample} status={status} analysisState={analysis} onRetry={onRetry} onUploadAnother={onUploadAnother} />)
  }

  beforeEach(() => { vi.clearAllMocks() })

  test('while analysing it shows progress, not a result', () => {
    renderFlow({ status: { status: 'analyzing' }, analysis: { status: 'running', progress: 42, eta: 90 } })
    expect(screen.getByRole('progressbar').getAttribute('aria-valuenow')).toBe('42')
    expect(screen.getByText(/About 2 min left/)).toBeTruthy()
    expect(useSimpleSummary).toHaveBeenCalledWith('abc', false)
  })

  test('before the first status poll it shows progress rather than crashing', () => {
    renderFlow({ status: { status: null } })
    expect(screen.getByRole('progressbar').getAttribute('aria-valuenow')).toBe('0')
  })

  test('a failed analysis shows an error with Try again, and never a result', () => {
    const onRetry = vi.fn()
    renderFlow({ status: { status: 'failed' }, onRetry })
    expect(screen.getByRole('alert').textContent).toContain("couldn't finish checking")
    fireEvent.click(screen.getByRole('button', { name: 'Try again' }))
    expect(onRetry).toHaveBeenCalledTimes(1)
    expect(screen.queryByText('No threats found')).toBeNull()
  })

  test('a socket error also counts as failed', () => {
    renderFlow({ analysis: { status: 'error', progress: 10 } })
    expect(screen.getByRole('alert')).toBeTruthy()
  })

  test('completed but still loading shows a loading message', () => {
    renderFlow({ summary: { view: null, loading: true, error: null } })
    expect(screen.getByText('Loading the result…')).toBeTruthy()
  })

  test('a failed summary request shows the error', () => {
    renderFlow({ summary: { view: null, loading: false, error: new Error('HTTP 500') } })
    expect(screen.getByRole('alert').textContent).toContain('HTTP 500')
  })

  test('a finished result renders and Check another app file calls back', () => {
    const onUploadAnother = vi.fn()
    renderFlow({ summary: { view: viewFor('dangerous'), loading: false, error: null }, onUploadAnother })
    expect(screen.getByRole('heading', { name: 'Dangerous' })).toBeTruthy()
    expect(useSimpleSummary).toHaveBeenCalledWith('abc', true)
    fireEvent.click(screen.getByRole('button', { name: 'Check another app file' }))
    expect(onUploadAnother).toHaveBeenCalledTimes(1)
  })
})

describe('ui mode storage', () => {
  beforeEach(() => { vi.stubGlobal('localStorage', memoryStorage()) })
  afterEach(() => { vi.restoreAllMocks(); vi.unstubAllGlobals() })

  test('defaults to Simple and ignores a bad saved value', () => {
    expect(readUiMode()).toBe('simple')
    localStorage.setItem(UI_MODE_KEY, 'expert')
    expect(readUiMode()).toBe('simple')
  })

  test('reads back a saved mode', () => {
    writeUiMode('advanced')
    expect(readUiMode()).toBe('advanced')
  })

  test('survives storage that throws, falling back to Simple', () => {
    vi.spyOn(console, 'warn').mockImplementation(() => {})
    const denied = () => { throw new Error('denied') }
    vi.stubGlobal('localStorage', { getItem: denied, setItem: denied })
    expect(readUiMode()).toBe('simple')
    expect(() => writeUiMode('advanced')).not.toThrow()
  })
})
