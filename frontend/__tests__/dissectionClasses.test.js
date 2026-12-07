import { describe, it, expect, vi, afterEach } from 'vitest'
import { fetchAllDissectionClasses } from '../src/api/dissectionClasses'

function jsonResponse(body, status = 200) {
  return { ok: status >= 200 && status < 300, status, json: async () => body }
}

describe('fetchAllDissectionClasses', () => {
  afterEach(() => vi.unstubAllGlobals())

  it('requests pages until every class is loaded', async () => {
    const fetchMock = vi.fn()
      .mockResolvedValueOnce(jsonResponse({ classes: [{ name: 'a' }, { name: 'b' }], total: 3 }))
      .mockResolvedValueOnce(jsonResponse({ classes: [{ name: 'c' }], total: 3 }))
    vi.stubGlobal('fetch', fetchMock)

    const result = await fetchAllDissectionClasses('http://api', 'abc')

    expect(result.classes.map((c) => c.name)).toEqual(['a', 'b', 'c'])
    expect(result.total).toBe(3)
    expect(fetchMock.mock.calls[0][0]).toBe('http://api/api/sample/abc/dissection/classes?offset=0&limit=200')
    expect(fetchMock.mock.calls[1][0]).toBe('http://api/api/sample/abc/dissection/classes?offset=2&limit=200')
  })

  it('stops on an empty page even if total says more', async () => {
    const fetchMock = vi.fn().mockResolvedValueOnce(jsonResponse({ classes: [], total: 10 }))
    vi.stubGlobal('fetch', fetchMock)

    const result = await fetchAllDissectionClasses('http://api', 'abc')

    expect(result).toEqual({ classes: [], total: 10 })
    expect(fetchMock).toHaveBeenCalledTimes(1)
  })

  it('throws with the HTTP status when a page fails', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValueOnce(jsonResponse({}, 500)))

    await expect(fetchAllDissectionClasses('http://api', 'abc')).rejects.toThrow('HTTP 500')
  })
})
