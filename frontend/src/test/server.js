import { vi } from 'vitest'
import { API_BASE_URL } from '../services/api'

/** Build a real Response-like object (Node/undici) for a JSON payload. */
export function jsonResponse(payload, status = 200) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { 'Content-Type': 'application/json' },
  })
}

/** Plain (non-JSON) response for malformed-body tests. */
export function textResponse(text, status = 200) {
  return new Response(text, { status, headers: { 'Content-Type': 'text/plain' } })
}

/**
 * Install a global fetch mock routing `METHOD path` to a canned response.
 * Route map values can be a Response, or a function (init) => Response.
 */
export function installFetchMock(routeMap) {
  const fetchMock = vi.fn(async (input, init = {}) => {
    const url = new URL(String(input))
    const path = `${url.pathname}${url.search}`
    const method = (init.method || 'GET').toUpperCase()
    const route = routeMap[`${method} ${path}`]
    if (!route) return jsonResponse({ detail: 'Not Found' }, 404)
    if (typeof route === 'function') return route(init)
    return route
  })
  vi.stubGlobal('fetch', fetchMock)
  return fetchMock
}

/** Install a fetch mock that never resolves (abort-triggered timeout). */
export function installFetchHang() {
  const fetchMock = vi.fn(
    (input, init = {}) =>
      new Promise((_, reject) => {
        init.signal &&
          init.signal.addEventListener('abort', () =>
            reject(Object.assign(new Error('The operation was aborted'), { name: 'AbortError' }))
          )
      })
  )
  vi.stubGlobal('fetch', fetchMock)
  return fetchMock
}

/** Install a fetch mock that always rejects (network unavailable). */
export function installFetchError(message = 'Failed to fetch') {
  const fetchMock = vi.fn(async () => {
    throw new TypeError(message)
  })
  vi.stubGlobal('fetch', fetchMock)
  return fetchMock
}

export function cleanupFetchMock() {
  vi.unstubAllGlobals()
}

export { API_BASE_URL }