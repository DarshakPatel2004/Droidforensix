import { useState, useEffect, useCallback, useRef, useReducer, lazy, Suspense } from 'react'
import { Routes, Route, useNavigate, useMatch } from 'react-router-dom'
import './App.css'
import './components/ui/primitives.css'
import { ToastProvider, useToast } from './components/Toast'
import UploadPanel from './components/UploadPanel'
const AnalysisView = lazy(() => import('./components/AnalysisView'))
import { ErrorBoundary } from './components/ErrorBoundary'
import SampleSearch from './components/SampleSearch'
import LoadingSpinner from './components/LoadingSpinner'
import { useSampleData } from './hooks/useSampleData'
import { apiFetch } from './api/client'
import { useSampleStatus } from './hooks/useSampleStatus'
import SampleNotReady from './components/SampleNotReady'
import SampleTabs from './components/SampleTabs'
import OverviewTab from './components/tabs/OverviewTab'
import NotesTab from './components/tabs/NotesTab'
import AttributionEvidence from './components/AttributionEvidence'
import RelatedSamples from './components/RelatedSamples'
import SampleList from './components/SampleList'
import SampleHeader from './components/SampleHeader'

const DissectionPage = lazy(() => import('./components/DissectionPage'))
const ThreatIntelView = lazy(() => import('./components/ThreatIntelView'))

/* eslint-disable react-hooks/set-state-in-effect */

const API_URL = 'http://localhost:8000'
const WS_URL = 'ws://localhost:8000/ws'
const debugLog = import.meta.env.DEV ? console.log : () => {}
// Keep in sync with TOTAL_STEPS in analysis/pipeline.py.
const PIPELINE_TOTAL_STEPS = 18
const WS_RECONNECT_BASE_MS = 3000
const WS_RECONNECT_MAX_MS = 30000

const MAX_RETRIES = 5
const RETRY_BASE_DELAY_MS = 2000

// Tabs for the selected sample. Only 'analysis' (Checks) is open during analysis, since it shows progress.
const SAMPLE_TABS = [
  { id: 'overview', label: 'Overview' },
  { id: 'attribution', label: 'Attribution' },
  { id: 'analysis', label: 'Checks' },
  { id: 'dissection', label: 'Investigation' },
  { id: 'threat-intel', label: 'Threat intel' },
  { id: 'notes', label: 'Notes' },
]
const SAMPLE_TAB_IDS = SAMPLE_TABS.map((t) => t.id)
const OPEN_DURING_ANALYSIS = new Set(['analysis'])

/**
 * HTTP status codes that should NOT be retried (client errors).
 */
const NO_RETRY_STATUSES = new Set([400, 413, 422, 429])
// Clearing work hides samples in this browser only. The backend keeps every analysis.
const CLEARED_SAMPLES_KEY = 'droidforensix:cleared-samples'

function readClearedSampleIds() {
  try {
    const parsed = JSON.parse(localStorage.getItem(CLEARED_SAMPLES_KEY) || '[]')
    return new Set(Array.isArray(parsed) ? parsed : [])
  } catch (err) {
    console.warn('Could not read the cleared samples list; showing all samples.', err)
    return new Set()
  }
}

function writeClearedSampleIds(ids) {
  try {
    localStorage.setItem(CLEARED_SAMPLES_KEY, JSON.stringify([...ids]))
  } catch (err) {
    console.warn('Could not save the cleared samples list; the clear will not survive a reload.', err)
  }
}

/**
 * HTTP status codes that should show a retrying message.
 */
const RETRYABLE_STATUSES = new Set([500, 502, 503, 504])

/**
 * Map HTTP status codes to user-facing error messages.
 */
function getHttpErrorMessage(status, body) {
  const detail = body?.detail || ''
  switch (status) {
    case 400:
      return `Invalid request: ${detail || 'Bad request'}`
    case 413:
      return detail || 'File too large. Maximum allowed size is 100MB.'
    case 422:
      return `Validation failed: ${detail || 'Invalid input'}`
    case 429:
      return 'Too many requests. Please wait a moment and try again.'
    case 500:
      return 'The server encountered an error. Check the backend logs for details.'
    case 502:
    case 503:
      return 'Backend is starting up or temporarily unavailable.'
    case 504:
      return 'The server took too long to respond. It may be overloaded.'
    default:
      return detail || `HTTP ${status}: Unexpected error`
  }
}

/**
 * Estimate total analysis duration from APK size.
 * Mirrors backend/_estimate_remaining_eta for the full pipeline.
 */
function estimateEtaSeconds(fileSizeBytes) {
  if (fileSizeBytes < 1_000_000) return 2.0 * PIPELINE_TOTAL_STEPS
  if (fileSizeBytes < 10_000_000) return 3.5 * PIPELINE_TOTAL_STEPS
  return 5.0 * PIPELINE_TOTAL_STEPS
}

/**
 * Analysis state reducer: maintains single source of truth for live analysis.
 * Replaces the old "liveEvents" array with a compact state dict.
 */
function analysisReducer(state, action) {
  switch (action.type) {
    case 'RESET':
      return {
        sampleId: null,
        status: null,
        currentStep: null,
        progress: 0,
        eta: null,
        startTime: null,
        metrics: {
          c2_count: 0,
          encoding_count: 0,
          payload_count: 0,
          threat_chain_count: 0,
        },
        stepTimings: {},
        verdictData: null,
        llmVerifications: {},
        fullReport: null,
        error: null,
        errorType: null,
      }

    case 'ANALYSIS_STARTED':
      return {
        ...state,
        sampleId: action.payload.sample_id,
        status: 'running',
        progress: 0,
        eta: action.payload.predicted_eta_seconds || null,
        startTime: state.startTime || Date.now(),
        stepTimings: {},
        llmVerifications: {},
        error: null,
        errorType: null,
      }

    case 'STEP_STARTED':
      return {
        ...state,
        currentStep: { number: action.payload.step_number, name: action.payload.step_name },
      }

    case 'STEP_COMPLETED': {
      const { step_number, total_steps, duration_seconds, remaining_eta_seconds, progress_percent, step_name } = action.payload
      const llmVerification = action.payload.llm_verification
      const newState = {
        ...state,
        progress: progress_percent ?? (step_number / (total_steps || PIPELINE_TOTAL_STEPS)) * 100,
        eta: remaining_eta_seconds,
        stepTimings: {
          ...state.stepTimings,
          [step_name]: duration_seconds,
        },
      }
      if (llmVerification) {
        newState.llmVerifications = {
          ...newState.llmVerifications,
          [step_name]: llmVerification,
        }
      }
      return newState
    }

    case 'METRIC_UPDATED': {
      const { metric_name, metric_value } = action.payload
      return {
        ...state,
        metrics: {
          ...state.metrics,
          [metric_name]: metric_value,
        },
      }
    }

    case 'ANALYSIS_COMPLETE':
      return {
        ...state,
        sampleId: action.payload.sample_id || state.sampleId,
        status: 'complete',
        progress: 100,
        eta: 0,
        verdictData: {
          verdict: action.payload.final_verdict,
          riskScore: action.payload.risk_score,
          totalDuration: action.payload.total_duration_seconds,
        },
        fullReport: action.payload.full_report || null,
      }

    case 'ERROR':
      return {
        ...state,
        status: 'error',
        error: action.payload.error_message,
        errorType: action.payload.error_type || 'internal_error',
      }

    default:
      return state
  }
}

/**
 * Upload retry states:
 * idle | retrying | exhausted | success
 */
const RETRY_STATE = {
  IDLE: 'idle',
  RETRYING: 'retrying',
  EXHAUSTED: 'exhausted',
}

// /sample/:id opens the same shell as /, with that sample already selected.
function App() {
  return (
    <Routes>
      <Route path="*" element={<ToastProvider><AppInner /></ToastProvider>} />
    </Routes>
  )
}

function AppInner() {
  const navigate = useNavigate()
  // One element for every path, so moving between / and /sample/:id never remounts the app.
  const sampleTabMatch = useMatch('/sample/:id/:tab')
  const sampleMatch = useMatch('/sample/:id')
  const routeSampleId = sampleTabMatch?.params.id || sampleMatch?.params.id
  const routeTab = sampleTabMatch?.params.tab
  const { addToast } = useToast()
  const [activeTab, setActiveTab] = useState('upload')
  const [samples, setSamples] = useState([])
  const [clearedSampleIds, setClearedSampleIds] = useState(readClearedSampleIds)
  const visibleSamples = samples.filter((s) => !clearedSampleIds.has(s.sha256))
  const [selectedSample, setSelectedSample] = useState(null)
  // Ids of the sample on screen. WebSocket events for any other sample are dropped (audit F-04).
  const selectedIdsRef = useRef([])
  useEffect(() => {
    selectedIdsRef.current = [selectedSample?.sha256, selectedSample?.sampleId, selectedSample?.uploadId].filter(Boolean)
  }, [selectedSample])
  const sampleStatus = useSampleStatus(
    selectedSample?.uploadId || selectedSample?.sha256 || selectedSample?.sampleId,
    selectedSample?.sha256,
  )
  const sampleReady = sampleStatus.status === 'completed'
  const lockedTabIds = sampleReady ? [] : SAMPLE_TABS.map((t) => t.id).filter((id) => !OPEN_DURING_ANALYSIS.has(id))

  // Opening /sample/:id directly selects that sample. Later selections come from handleSelectSample.
  useEffect(() => {
    if (!routeSampleId || selectedSample) return
    setSelectedSample({ sampleId: routeSampleId, sha256: routeSampleId, fileName: routeSampleId.substring(0, 16) })
    setActiveTab(SAMPLE_TAB_IDS.includes(routeTab) ? routeTab : 'overview')
  }, [routeSampleId, routeTab, selectedSample])

  // /sample/:id with no tab is the same page as /sample/:id/overview; make the URL say so.
  useEffect(() => {
    if (routeSampleId && !routeTab) navigate(`/sample/${routeSampleId}/overview`, { replace: true })
  }, [routeSampleId, routeTab, navigate])

  // Connection states (Phase 6)
  const [httpStatus, setHttpStatus] = useState('reconnecting') // connected | reconnecting | failed
  const [wsState, setWsState] = useState('connecting')       // connected | reconnecting | failed
  const wsRef = useRef(null)

  // Upload retry state (Phase 4)
  const [retryState, setRetryState] = useState(RETRY_STATE.IDLE)
  const [retryAttempt, setRetryAttempt] = useState(0)
  const [retryEta, setRetryEta] = useState(null)
  const retryFileRef = useRef(null)
  const retryTimerRef = useRef(null)
  const retryAbortRef = useRef(null)

  // Unified analysis state (replaces liveEvents + analysisStatus)
  const [analysisState, dispatch] = useReducer(analysisReducer, {
    sampleId: null,
    status: null,
    progress: 0,
    eta: null,
    startTime: null,
    metrics: {
      c2_count: 0,
      encoding_count: 0,
      payload_count: 0,
      threat_chain_count: 0,
    },
    stepTimings: {},
    verdictData: null,
    llmVerifications: {},
    fullReport: null,
    error: null,
    errorType: null,
  })

  // A sample opened by URL has no list entry to seed the analysis state, so once it is complete,
  // load its result and seed the state with the real verdict.
  useEffect(() => {
    let cancelled = false
    // shortcut: seeds the sidebar with the backend's max page (1000); beyond 1000 samples the list needs paging.
    apiFetch('/api/samples?limit=1000')
      .then((body) => {
        if (cancelled) return
        const saved = (body.samples || []).map((s) => ({
          sampleId: s.sha256 || s.id,
          sha256: s.sha256 || s.id,
          fileName: s.name,
          severity: s.severity,
          risk_score: s.risk_score,
          family: s.family,
          status: 'analyzed',
        }))
        setSamples((prev) => [...prev, ...saved.filter((s) => !prev.some((p) => p.sha256 === s.sha256))])
      })
      .catch(() => {})
    return () => { cancelled = true }
  }, [])

  const routeResult = useSampleData(routeSampleId || null, routeSampleId && sampleReady ? `/api/sample/${routeSampleId}` : null)
  // A sample opened by URL starts with its hash as the name; use the real file name once the result loads.
  useEffect(() => {
    const name = routeResult.data?.metadata?.sample_name
    if (!name || !routeSampleId) return
    setSelectedSample((s) => (s && s.sampleId === routeSampleId && s.fileName !== name ? { ...s, fileName: name } : s))
  }, [routeResult.data, routeSampleId])

  useEffect(() => {
    if (!routeSampleId || !sampleReady || !routeResult.data || analysisState?.status === 'complete') return
    const llm = routeResult.data.llm_assessment || {}
    dispatch({
      type: 'ANALYSIS_COMPLETE',
      payload: {
        sample_id: routeSampleId,
        total_duration_seconds: null,
        step_timings: {},
        final_verdict: llm.severity || 'unknown',
        risk_score: llm.risk_score || 0,
      },
    })
  }, [routeSampleId, sampleReady, routeResult.data, analysisState?.status])

  // --- Backend health check + polling (Phase 5) ---
  const checkBackendHealth = useCallback(async () => {
    try {
      const controller = new AbortController()
      const timeoutId = setTimeout(() => controller.abort(), 5000)
      const response = await fetch(`${API_URL}/`, { signal: controller.signal })
      clearTimeout(timeoutId)
      if (response.ok) {
        setHttpStatus('connected')
        return true
      }
      setHttpStatus('failed')
      return false
    } catch {
      setHttpStatus('failed')
      return false
    }
  }, [])

  // Initial health check + polling when offline (Phase 5)
  useEffect(() => {
    let pollTimer
    // Effects can unmount before the first check resolves (StrictMode runs them twice in dev).
    let cancelled = false

    checkBackendHealth().then(ok => {
      if (!cancelled && !ok) {
        // Start polling every 2s when backend is offline
        pollTimer = setInterval(() => {
          checkBackendHealth().then(recovered => {
            if (recovered) {
              clearInterval(pollTimer)
              addToast('Backend is online', 'success')
            }
          })
        }, 2000)
      }
    })

    return () => {
      cancelled = true
      clearInterval(pollTimer)
    }
  }, [checkBackendHealth, addToast])

  // Update topbar status dot based on combined HTTP + WS state (Phase 6)
  const backendReady = httpStatus === 'connected' && wsState === 'connected'
  // const backendReconnecting = httpStatus === 'reconnecting' || wsState === 'reconnecting'

  /**
   * Unified WebSocket message handler.
   */
  const handleWsMessage = useCallback((message) => {
    const { event_type, data } = message

    debugLog('[WS]', event_type, data?.sample_id)

    // Realtime broadcasts reach every connection; ignore events for another sample.
    const ids = selectedIdsRef.current
    if (data?.sample_id && ids.length > 0 && !ids.includes(data.sample_id)) return

    switch (event_type) {
      case 'pong':
        break
      case 'step_started':
        dispatch({ type: 'STEP_STARTED', payload: data })
        break
      case 'analysis_started':
        dispatch({ type: 'ANALYSIS_STARTED', payload: data })
        break
      case 'step_completed':
        dispatch({ type: 'STEP_COMPLETED', payload: data })
        break
      case 'metric_updated':
        dispatch({ type: 'METRIC_UPDATED', payload: data })
        break
      case 'analysis_complete':
        dispatch({ type: 'ANALYSIS_COMPLETE', payload: data })
        // Sidebar entries created on upload stay 'uploaded' until this event.
        setSamples(prev => prev.map(s => (s.sha256 === data.sample_id ? { ...s, status: 'analyzed' } : s)))
        break
      case 'error':
        dispatch({ type: 'ERROR', payload: data })
        break
      default:
        debugLog('[WS] Unknown event:', event_type)
    }
  }, [])

  // WebSocket connection for live pipeline events
  useEffect(() => {
    let ws
    let reconnectTimer
    let pingTimer
    // Set on unmount. close() is asynchronous, so ws.onclose still fires after
    // this effect's cleanup; without this guard it would arm a fresh reconnect
    // timer that nothing can ever clear, leaking one live socket per navigation.
    let disposed = false
    // Consecutive failed connects; reset on open. Drives exponential backoff.
    let attempt = 0

    const connect = () => {
      if (disposed) return
      try {
        debugLog('[WS] Connecting to', WS_URL)
        ws = new WebSocket(WS_URL)
        wsRef.current = ws

        ws.onopen = () => {
          debugLog('[WS] Connected')
          attempt = 0
          setWsState('connected')
          setHttpStatus(prev => prev === 'failed' ? 'connected' : prev)
          // Send ping to keep connection alive
          ws.send(JSON.stringify({ action: 'ping' }))
          pingTimer = setInterval(() => {
            if (ws.readyState === WebSocket.OPEN) {
              ws.send(JSON.stringify({ action: 'ping' }))
            }
          }, 20000)
        }

        ws.onmessage = (event) => {
          try {
            const message = JSON.parse(event.data)
            handleWsMessage(message)
          } catch (err) {
            console.error('[WS] Failed to parse message:', err)
          }
        }

        ws.onclose = () => {
          if (disposed) return
          clearInterval(pingTimer)
          setWsState('reconnecting')
          const delay = Math.min(WS_RECONNECT_MAX_MS, WS_RECONNECT_BASE_MS * 2 ** attempt)
          attempt += 1
          debugLog(`[WS] Disconnected, reconnecting in ${delay / 1000}s...`)
          reconnectTimer = setTimeout(connect, delay)
        }

        ws.onerror = (err) => {
          if (disposed) return
          console.error('[WS] Error:', err)
          setWsState('failed')
        }
      } catch (err) {
        if (disposed) return
        console.error('[WS] Failed to create WebSocket:', err)
        setWsState('failed')
        reconnectTimer = setTimeout(connect, 5000)
      }
    }

    connect()

    return () => {
      disposed = true
      clearTimeout(reconnectTimer)
      clearInterval(pingTimer)
      if (ws) {
        // Detach before closing so the late onclose cannot re-arm a reconnect.
        ws.onclose = null
        ws.onerror = null
        ws.onmessage = null
        ws.onopen = null
        ws.close()
      }
    }
  }, []) // eslint-disable-line react-hooks/exhaustive-deps

  const analyzeUpload = useCallback(async (uploadId) => {
    try {
      const response = await fetch(`${API_URL}/api/analyze/${uploadId}`, {
        method: 'POST',
      })
      const data = await response.json().catch(() => ({}))
      if (!response.ok) {
        dispatch({ type: 'ERROR', payload: { error_message: data.detail || `Analysis request failed (HTTP ${response.status})` } })
        return
      }
      debugLog('Analysis triggered:', data)
    } catch (error) {
      console.error('Analysis failed:', error)
      dispatch({ type: 'ERROR', payload: { error_message: error.message } })
    }
  }, [])


  const retryAnalysis = useCallback(() => {
    if (!selectedSample) return
    const uploadId = selectedSample.uploadId
    if (!uploadId) return

    dispatch({ type: 'RESET' })

    dispatch({
      type: 'ANALYSIS_STARTED',
      payload: {
        sample_id: selectedSample.sha256,
        sample_name: selectedSample.fileName,
        file_size_bytes: 0,
        total_steps: PIPELINE_TOTAL_STEPS,
        predicted_eta_seconds: estimateEtaSeconds(selectedSample.fileSize || 0),
      },
    })

    analyzeUpload(uploadId)
  }, [selectedSample, analyzeUpload])

  /**
   * Core upload function with retry support (Phases 1, 4).
   * On retryable failure, stores file and begins exponential backoff loop.
   */
  const executeUpload = useCallback(async (file) => {
    const controller = new AbortController()
    retryAbortRef.current = controller

    const formData = new FormData()
    formData.append('file', file)

    try {
      const response = await fetch(`${API_URL}/api/upload`, {
        method: 'POST',
        body: formData,
        signal: controller.signal,
      })

      if (response.ok) {
        const data = await response.json()

        const newSample = {
          uploadId: data.upload_id,
          sha256: data.sha256,
          fileName: file.name,
          status: 'uploaded',
          uploadedAt: new Date().toISOString(),
        }

        dispatch({ type: 'RESET' })
        setSamples(prev => [newSample, ...prev])
        // A fresh upload of a previously cleared file should show again.
        if (clearedSampleIds.has(data.sha256)) {
          const next = new Set(clearedSampleIds)
          next.delete(data.sha256)
          writeClearedSampleIds(next)
          setClearedSampleIds(next)
        }
        setSelectedSample(newSample)
        setActiveTab('analysis')

        dispatch({
          type: 'ANALYSIS_STARTED',
          payload: {
            sample_id: data.sha256,
            sample_name: file.name,
            file_size_bytes: file.size,
            total_steps: PIPELINE_TOTAL_STEPS,
            predicted_eta_seconds: estimateEtaSeconds(file.size),
          },
        })

      analyzeUpload(data.upload_id)

      addToast('Upload complete. Starting analysis...', 'success')
      return 'success'
      }

      // Parse error body
      let errorBody = {}
      try {
        errorBody = await response.json()
      } catch { /* ignore parse errors */ }

      const errorMsg = getHttpErrorMessage(response.status, errorBody)

      // Don't retry client errors (400, 413, 422, 429)
      if (NO_RETRY_STATUSES.has(response.status)) {
        addToast(errorMsg, 'error', { duration: 0 })
        return 'non-retryable'
      }

      // Server error (5xx) — retryable
      if (RETRYABLE_STATUSES.has(response.status) || response.status >= 500) {
        throw new Error(errorMsg)
      }

      // Other unexpected status
      addToast(errorMsg, 'error', { duration: 0 })
      return 'non-retryable'
    } catch (error) {
      if (error.name === 'AbortError') {
        return false // User cancelled
      }

      const isNetworkError = error.message === 'Failed to fetch' ||
        error.message.includes('Failed to fetch') ||
        error.message.includes('NetworkError') ||
        error.message.includes('timeout')

      const errorMsg = isNetworkError
        ? 'Cannot reach backend'
        : error.message || 'Upload failed'

      throw new Error(errorMsg, { cause: error })
    }
  }, [analyzeUpload, addToast, clearedSampleIds])

  /**
   * Retry loop with exponential backoff (Phase 4).
   */
  const startRetryLoop = useCallback(async (file) => {
    retryFileRef.current = file
    setRetryState(RETRY_STATE.RETRYING)
    setRetryAttempt(1)

    for (let attempt = 1; attempt <= MAX_RETRIES; attempt++) {
      setRetryAttempt(attempt)

      // Exponential backoff with jitter: base * 2^(attempt-1) + random jitter
      const delay = Math.min(
        RETRY_BASE_DELAY_MS * Math.pow(2, attempt - 1),
        32000
      )
      const jitter = Math.random() * 1000
      const totalWait = delay + jitter

      // Show countdown
      const waitSeconds = Math.ceil(totalWait / 1000)
      setRetryEta(waitSeconds)

      // Countdown timer
      for (let remaining = waitSeconds; remaining > 0; remaining--) {
        setRetryEta(remaining)
        await new Promise((resolve, reject) => {
          const checkAbort = () => {
            if (!retryFileRef.current) {
              clearInterval(checkInterval)
              clearTimeout(timer)
              reject(new Error('cancelled'))
            }
          }
          const checkInterval = setInterval(checkAbort, 200)
          const timer = setTimeout(() => {
            clearInterval(checkInterval)
            resolve()
          }, 1000)
          retryTimerRef.current = timer
        }).catch(() => {
          setRetryState(RETRY_STATE.IDLE)
          setRetryAttempt(0)
          setRetryEta(null)
          return
        })

        if (!retryFileRef.current) return // Cancelled
      }

      addToast(`Retrying upload... attempt ${attempt}/${MAX_RETRIES}`, 'warning')

      try {
      const result = await executeUpload(file, attempt - 1)
      if (result === 'success') return
      if (result === 'non-retryable') {
        setRetryState(RETRY_STATE.IDLE)
        setRetryAttempt(0)
        setRetryEta(null)
        retryFileRef.current = null
        return
      }
      } catch {
        // Error already shown via toast
      }

      if (!retryFileRef.current) return // Cancelled
    }

    // All retries exhausted
    setRetryState(RETRY_STATE.EXHAUSTED)
    setRetryAttempt(0)
    setRetryEta(null)
    addToast(`Upload failed after ${MAX_RETRIES} attempts`, 'error', { duration: 0 })
  }, [executeUpload, addToast])

  const cancelRetry = useCallback(() => {
    clearTimeout(retryTimerRef.current)
    retryAbortRef.current?.abort()
    retryFileRef.current = null
    setRetryState(RETRY_STATE.IDLE)
    setRetryAttempt(0)
    setRetryEta(null)
  }, [])

  /**
   * Main upload handler — called by UploadPanel (Phases 1, 2, 4).
   */
  const handleUpload = useCallback(async (file) => {
    // If retry is in progress, ignore new selection
    if (retryState === RETRY_STATE.RETRYING) {
      addToast('Upload in progress. Cancel current upload first.', 'warning')
      return
    }

    // Reset retry state
    setRetryState(RETRY_STATE.IDLE)
    setRetryAttempt(0)

    // Execute first attempt
    addToast('Uploading APK...', 'info')
    try {
      const result = await executeUpload(file, 0)
      if (result !== 'success' && result !== 'non-retryable') {
        startRetryLoop(file)
      }
    } catch (error) {
      addToast(error.message, 'warning')
      startRetryLoop(file)
    }
  }, [retryState, executeUpload, startRetryLoop, addToast])

  const handleSelectSample = (sample) => {
    const sid = sample?.sampleId || sample?.sha256 || sample?.uploadId || sample
    setSelectedSample(typeof sample === 'string' ? { sampleId: sample, sha256: sample } : sample)
    const isAlreadyAnalyzed = sample?.status === 'analyzed' || sample?.status === 'completed'
    setActiveTab(isAlreadyAnalyzed ? 'overview' : 'analysis')
    if (sid) navigate(`/sample/${sid}`, { replace: true })

    const sampleId = sample?.sampleId || sample?.sha256 || sample?.uploadId
    const isAnalyzed = sample?.status === 'analyzed' || sample?.status === 'completed'

    if (isAnalyzed && sampleId) {
      dispatch({
        type: 'ANALYSIS_COMPLETE',
        payload: {
          sample_id: sampleId || sample?.sha256,
          total_duration_seconds: null,
          step_timings: {},
          final_verdict: sample?.severity || 'unknown',
          risk_score: sample?.risk_score || 0,
        },
      })
    } else {
      dispatch({ type: 'RESET' })
    }
  }

  const clearWork = () => {
    const next = new Set(clearedSampleIds)
    samples.forEach((s) => { if (s.sha256) next.add(s.sha256) })
    writeClearedSampleIds(next)
    setClearedSampleIds(next)
    addToast('Sample list cleared. Analyses are still on the backend.', 'info')
  }

  const selectSampleTab = (tab) => {
    setActiveTab(tab)
    const id = selectedSample?.sha256 || selectedSample?.sampleId
    if (id) navigate(`/sample/${id}/${tab}`, { replace: true })
  }


  return (
    <div className="workbench">
        <a className="skip-link" href="#main-content">Skip to content</a>
        <SampleList
          samples={visibleSamples}
          selectedId={selectedSample?.sha256 || selectedSample?.sampleId}
          backendReady={backendReady}
          onUpload={() => { setSelectedSample(null); setActiveTab('upload'); navigate('/') }}
          onSelect={handleSelectSample}
        />
        <div className="workbench-main">
        <section className="content" id="main-content" role="main" aria-label="Sample view">
          {selectedSample && activeTab !== 'upload' && (
            <SampleHeader key={selectedSample.sha256 || selectedSample.sampleId} sample={selectedSample} status={sampleStatus.status} verdict={sampleStatus.verdict} ready={sampleReady} apiUrl={API_URL} />
          )}
          {selectedSample && activeTab !== 'upload' && (
            <SampleTabs tabs={SAMPLE_TABS} activeTab={activeTab} lockedIds={lockedTabIds} onSelect={selectSampleTab} />
          )}
          {activeTab === 'upload' && (
            <div className="view-wrapper">
              <div className="workspace-grid">
                <UploadPanel
                  onUpload={handleUpload}
                  samples={visibleSamples}
                  onClearSamples={clearWork}
                  onSelectSample={handleSelectSample}
                  retryState={retryState}
                  retryAttempt={retryAttempt}
                  retryEta={retryEta}
                  cancelRetry={cancelRetry}
                  backendOnline={httpStatus === 'connected'}
                />
                <div>
                  <div className="section-title" style={{ marginBottom: 12 }}>
                    Sample Search
                  </div>
                  <SampleSearch
                    apiUrl={API_URL}
                    samples={visibleSamples}
                    onSelect={handleSelectSample}
                  />
                </div>
              </div>
            </div>
          )}

          {activeTab !== 'upload' && activeTab !== 'analysis' && selectedSample && !sampleReady && (
            <div className="view-wrapper">
              <SampleNotReady status={sampleStatus.status} error={sampleStatus.error} />
            </div>
          )}

          {activeTab === 'analysis' && selectedSample && (
            <div className="view-wrapper">
              <ErrorBoundary>
                <Suspense fallback={<LoadingSpinner message="Loading analysis..." />}>
                  <AnalysisView
                    sample={selectedSample}
                    analysisState={analysisState}
                    apiUrl={API_URL}
                    onRetry={retryAnalysis}
                  />
                </Suspense>
              </ErrorBoundary>
            </div>
          )}

          {activeTab === 'overview' && selectedSample && sampleReady && (
            <div className="view-wrapper">
              <ErrorBoundary>
                <OverviewTab sampleId={selectedSample.sha256 || selectedSample.sampleId} />
              </ErrorBoundary>
            </div>
          )}

          {activeTab === 'attribution' && selectedSample && sampleReady && (
            <div className="view-wrapper" style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
              <ErrorBoundary>
                <AttributionEvidence sampleId={selectedSample.sha256 || selectedSample.sampleId} apiUrl={API_URL} />
                <RelatedSamples
                  sampleId={selectedSample.sha256 || selectedSample.sampleId}
                  apiUrl={API_URL}
                  onSelect={handleSelectSample}
                />
              </ErrorBoundary>
            </div>
          )}

          {activeTab === 'notes' && selectedSample && sampleReady && (
            <div className="view-wrapper">
              <ErrorBoundary>
                <NotesTab key={selectedSample.sha256 || selectedSample.sampleId} sampleId={selectedSample.sha256 || selectedSample.sampleId} />
              </ErrorBoundary>
            </div>
          )}

          {activeTab === 'dissection' && selectedSample && sampleReady && (
            <div className="view-wrapper">
              <ErrorBoundary>
                <Suspense fallback={<LoadingSpinner message="Loading dissection..." />}>
                  <DissectionPage
                    sample={selectedSample}
                    apiUrl={API_URL}
                  />
                </Suspense>
              </ErrorBoundary>
            </div>
          )}


          {activeTab === 'threat-intel' && selectedSample && sampleReady && (
            <div className="view-wrapper">
              <Suspense fallback={<LoadingSpinner message="Loading threat intelligence..." />}>
                <ErrorBoundary>
                  <ThreatIntelView
                    sample={selectedSample}
                    apiUrl={API_URL}
                  />
                </ErrorBoundary>
              </Suspense>
            </div>
          )}
        </section>
      </div>
    </div>
  )
}

export default App
