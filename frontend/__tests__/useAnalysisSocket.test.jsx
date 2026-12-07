import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { renderHook, act } from '@testing-library/react'
import { useAnalysisSocket } from '../src/hooks/useAnalysisSocket'
import { WS_URL } from '../src/api/client'

// Minimal stand-in for the browser WebSocket: the test drives open, message and close by hand.
class FakeSocket {
  static OPEN = 1
  static instances = []
  constructor(url) {
    this.url = url
    this.readyState = FakeSocket.OPEN
    this.sent = []
    FakeSocket.instances.push(this)
  }
  send(data) { this.sent.push(data) }
  close() {}
}

describe('useAnalysisSocket', () => {
  beforeEach(() => {
    FakeSocket.instances = []
    vi.stubGlobal('WebSocket', FakeSocket)
  })
  afterEach(() => vi.unstubAllGlobals())

  it('connects to the shared WS_URL and reports connected on open', () => {
    const onOpen = vi.fn()
    const { result, unmount } = renderHook(() => useAnalysisSocket({ onMessage: vi.fn(), onOpen }))
    const socket = FakeSocket.instances[0]

    expect(socket.url).toBe(WS_URL)
    act(() => socket.onopen())

    expect(result.current).toBe('connected')
    expect(onOpen).toHaveBeenCalledTimes(1)
    expect(socket.sent).toContain(JSON.stringify({ action: 'ping' }))
    unmount()
  })

  it('passes parsed messages to onMessage and ignores malformed ones', () => {
    const onMessage = vi.fn()
    const consoleError = vi.spyOn(console, 'error').mockImplementation(() => {})
    const { unmount } = renderHook(() => useAnalysisSocket({ onMessage, onOpen: vi.fn() }))
    const socket = FakeSocket.instances[0]

    act(() => socket.onmessage({ data: JSON.stringify({ event_type: 'step_started' }) }))
    act(() => socket.onmessage({ data: 'not json' }))

    expect(onMessage).toHaveBeenCalledTimes(1)
    expect(onMessage).toHaveBeenCalledWith({ event_type: 'step_started' })
    expect(consoleError).toHaveBeenCalled()
    consoleError.mockRestore()
    unmount()
  })

  it('reports reconnecting after the socket closes', () => {
    const { result, unmount } = renderHook(() => useAnalysisSocket({ onMessage: vi.fn(), onOpen: vi.fn() }))
    const socket = FakeSocket.instances[0]
    act(() => socket.onopen())

    act(() => socket.onclose())

    expect(result.current).toBe('reconnecting')
    unmount()
  })
})
