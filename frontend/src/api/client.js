const cache = new Map()

export class ApiError extends Error {
  constructor(status, body) {
    super(typeof body === 'string' ? body : body?.detail || `HTTP ${status}`)
    this.status = status
    this.body = body
  }
}

// The one place the backend address comes from. Set VITE_API_URL to change it.
export const API_URL = (import.meta.env.VITE_API_URL || 'http://localhost:8000').replace(/\/+$/, '')
export const WS_URL = `${API_URL.replace(/^http/, 'ws')}/ws`

function buildUrl(path) {
  if (path.startsWith('http://') || path.startsWith('https://')) return path
  const base = API_URL
  const clean = path.replace(/^\/+/, '')
  return `${base}/${clean}`
}

export async function apiFetch(path, options = {}) {
  const url = buildUrl(path)
  const res = await fetch(url, {
    ...options,
    headers: { 'Content-Type': 'application/json', ...options.headers },
  })
  if (!res.ok) {
    let body
    try { body = await res.json() } catch { body = await res.text().catch(() => null) }
    throw new ApiError(res.status, body)
  }
  return res.json()
}

// fetch() cannot report upload progress, so uploads use XMLHttpRequest. It resolves to a real
// Response, so callers handle it the same way as fetch(). onProgress receives a fraction 0 to 1.
export function uploadWithProgress(url, formData, { signal, onProgress } = {}) {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest()
    xhr.open('POST', url)
    xhr.responseType = 'text'
    xhr.upload.onprogress = (event) => {
      if (event.lengthComputable && onProgress) onProgress(event.loaded / event.total)
    }
    xhr.onload = () => {
      const contentType = xhr.getResponseHeader('Content-Type') || 'application/json'
      resolve(new Response(xhr.responseText, { status: xhr.status, headers: { 'Content-Type': contentType } }))
    }
    xhr.onerror = () => reject(new TypeError('Network error during upload'))
    xhr.onabort = () => reject(new DOMException('Upload aborted', 'AbortError'))
    if (signal) {
      if (signal.aborted) {
        reject(new DOMException('Upload aborted', 'AbortError'))
        return
      }
      signal.addEventListener('abort', () => xhr.abort(), { once: true })
    }
    xhr.send(formData)
  })
}

export function apiFetchCached(path, options) {
  const key = path + (options ? JSON.stringify(options) : '')
  if (!cache.has(key)) {
    const pending = apiFetch(path, options)
    // Evict failures so a transient error or a 404 before analysis finishes is not served for the session.
    pending.catch(() => {
      if (cache.get(key) === pending) cache.delete(key)
    })
    cache.set(key, pending)
  }
  return cache.get(key)
}

export function clearApiCache() {
  cache.clear()
}
