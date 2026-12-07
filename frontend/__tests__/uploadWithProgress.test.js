import { describe, it, expect, vi, afterEach } from 'vitest'
import { uploadWithProgress } from '../src/api/client'

// Fake XMLHttpRequest: the test fires upload progress and load events by hand.
class FakeXhr {
  static last = null
  constructor() {
    this.upload = {}
    this.responseText = ''
    this.status = 0
    FakeXhr.last = this
  }
  open(method, url) { this.method = method; this.url = url }
  send(body) { this.body = body }
  abort() { this.onabort?.() }
  getResponseHeader() { return 'application/json' }
}

describe('uploadWithProgress', () => {
  afterEach(() => vi.unstubAllGlobals())

  it('reports byte progress and resolves to a Response with the server status', async () => {
    vi.stubGlobal('XMLHttpRequest', FakeXhr)
    const onProgress = vi.fn()
    const formData = new FormData()

    const pending = uploadWithProgress('http://api/api/upload', formData, { onProgress })
    const xhr = FakeXhr.last
    expect(xhr.method).toBe('POST')
    expect(xhr.url).toBe('http://api/api/upload')
    expect(xhr.body).toBe(formData)

    xhr.upload.onprogress({ lengthComputable: true, loaded: 50, total: 200 })
    expect(onProgress).toHaveBeenCalledWith(0.25)

    xhr.status = 201
    xhr.responseText = JSON.stringify({ upload_id: 'u1' })
    xhr.onload()
    const response = await pending
    expect(response.status).toBe(201)
    expect(response.ok).toBe(true)
    expect(await response.json()).toEqual({ upload_id: 'u1' })
  })

  it('rejects with AbortError when the signal aborts', async () => {
    vi.stubGlobal('XMLHttpRequest', FakeXhr)
    const controller = new AbortController()

    const pending = uploadWithProgress('http://api/api/upload', new FormData(), { signal: controller.signal })
    controller.abort()

    await expect(pending).rejects.toMatchObject({ name: 'AbortError' })
  })

  it('rejects with a TypeError on a network error', async () => {
    vi.stubGlobal('XMLHttpRequest', FakeXhr)

    const pending = uploadWithProgress('http://api/api/upload', new FormData())
    FakeXhr.last.onerror()

    await expect(pending).rejects.toBeInstanceOf(TypeError)
  })
})
