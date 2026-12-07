import { describe, test, expect, vi, beforeEach } from 'vitest'
import { render, screen, fireEvent, waitFor } from '@testing-library/react'
import { apiFetch } from '../src/api/client'
import SampleList from '../src/components/SampleList'
import SampleHeader from '../src/components/SampleHeader'
import { UiModeContext } from '../src/state/uiMode'

const inMode = (mode, ui) => (
  <UiModeContext.Provider value={{ mode, setMode: () => {} }}>{ui}</UiModeContext.Provider>
)

vi.mock('../src/api/client', () => {
  const apiFetch = vi.fn((url) => Promise.resolve(url.endsWith('/attribution') ? { family: 'KungFu', confidence: 0.8 } : { status: 'confirmed' }))
  // SampleHeader reads attribution through the cache; the mock serves both from one fake.
  return { apiFetch, apiFetchCached: apiFetch }
})

const samples = [
  { sha256: 'aaa111', fileName: 'alpha.apk', family: 'KungFu' },
  { sha256: 'bbb222', fileName: 'beta.apk', family: 'unknown' },
]

describe('SampleList', () => {
  test('lists samples and filters by search text', () => {
    render(inMode('advanced', <SampleList samples={samples} selectedId="aaa111" backendReady onUpload={() => {}} onSelect={() => {}} />))
    expect(screen.getByText('alpha.apk')).toBeTruthy()
    expect(screen.getByText('beta.apk')).toBeTruthy()
    fireEvent.change(screen.getByPlaceholderText('Filter by name, family or hash'), { target: { value: 'kung' } })
    expect(screen.queryByText('beta.apk')).toBeNull()
    expect(screen.getByText('alpha.apk').closest('button').getAttribute('aria-current')).toBe('true')
  })

  test('upload button and sample click call their handlers', () => {
    const onUpload = vi.fn()
    const onSelect = vi.fn()
    render(inMode('advanced', <SampleList samples={samples} selectedId={null} backendReady={false} onUpload={onUpload} onSelect={onSelect} />))
    fireEvent.click(screen.getByText('New upload'))
    fireEvent.click(screen.getByText('beta.apk'))
    expect(onUpload).toHaveBeenCalledTimes(1)
    expect(onSelect).toHaveBeenCalledWith(samples[1])
    expect(screen.getByText('Backend offline')).toBeTruthy()
  })

  test('Simple mode uses plain labels and hides severity and family', () => {
    const rated = [{ sha256: 'aaa111', fileName: 'alpha.apk', family: 'KungFu', severity: 'low', risk_score: 0 }]
    const onUpload = vi.fn()
    render(inMode('simple', <SampleList samples={rated} selectedId={null} backendReady onUpload={onUpload} onSelect={() => {}} />))
    fireEvent.click(screen.getByText('Check an app file'))
    expect(onUpload).toHaveBeenCalledTimes(1)
    expect(screen.getByPlaceholderText('Filter by name')).toBeTruthy()
    expect(screen.getByText('alpha.apk')).toBeTruthy()
    expect(screen.queryByText('KungFu')).toBeNull()
    expect(screen.queryByText(/^low/)).toBeNull()
  })
})

describe('SampleHeader', () => {
  beforeEach(() => { vi.clearAllMocks() })
  test('shows verdict, family with confidence, analysis and analyst status', async () => {
    render(<SampleHeader sample={{ ...samples[0], severity: 'high', risk_score: 78 }} status="completed" ready apiUrl="http://x" />)
    expect(screen.getByText('completed')).toBeTruthy()
    expect(screen.getByText('high · 78/100')).toBeTruthy()
    await waitFor(() => expect(screen.getByText('KungFu · 80% confidence')).toBeTruthy())
    await waitFor(() => expect(screen.getByText('confirmed')).toBeTruthy())
    expect(screen.getByText('CSV').getAttribute('href')).toContain('/threat-intel/export/csv')
  })

  test('hides exports and shows a dash for family until analysis is ready', () => {
    render(<SampleHeader sample={samples[1]} status="running" ready={false} apiUrl="http://x" />)
    expect(screen.queryByLabelText('Exports')).toBeNull()
    expect(screen.getByText('Not yet scored')).toBeTruthy()
    expect(screen.getAllByText('—').length).toBe(2)
    expect(apiFetch).not.toHaveBeenCalled()
  })
})
