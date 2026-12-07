import { useEffect, useRef, useState } from 'react'
import { WS_URL } from '../api/client'

const debugLog = import.meta.env.DEV ? console.log : () => {}

const WS_RECONNECT_BASE_MS = 3000
const WS_RECONNECT_MAX_MS = 30000
const WS_PING_INTERVAL_MS = 20000
const WS_CONNECT_RETRY_MS = 5000

// Keeps one WebSocket open to the backend for live pipeline events, reconnecting with backoff.
// onMessage receives each parsed message; onOpen runs each time the socket connects.
// Returns the socket state: connecting | connected | reconnecting | failed.
export function useAnalysisSocket({ onMessage, onOpen }) {
  const [wsState, setWsState] = useState('connecting')

  // Refs keep the latest callbacks without reconnecting the socket when they change.
  const onMessageRef = useRef(onMessage)
  const onOpenRef = useRef(onOpen)
  useEffect(() => {
    onMessageRef.current = onMessage
    onOpenRef.current = onOpen
  })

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

        ws.onopen = () => {
          debugLog('[WS] Connected')
          attempt = 0
          setWsState('connected')
          onOpenRef.current?.()
          // Send ping to keep connection alive
          ws.send(JSON.stringify({ action: 'ping' }))
          pingTimer = setInterval(() => {
            if (ws.readyState === WebSocket.OPEN) {
              ws.send(JSON.stringify({ action: 'ping' }))
            }
          }, WS_PING_INTERVAL_MS)
        }

        ws.onmessage = (event) => {
          try {
            const message = JSON.parse(event.data)
            onMessageRef.current(message)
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
        reconnectTimer = setTimeout(connect, WS_CONNECT_RETRY_MS)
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
  }, [])

  return wsState
}
