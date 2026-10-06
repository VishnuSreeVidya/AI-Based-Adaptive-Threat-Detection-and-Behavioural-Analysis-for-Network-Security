import { describe, it, expect, afterEach } from 'vitest'
import { api, request, ApiError } from './api'
import {
  installFetchMock,
  installFetchHang,
  installFetchError,
  jsonResponse,
  textResponse,
  cleanupFetchMock,
} from '../test/server'

const routes = routeMap => installFetchMock(routeMap)

describe('api service layer', () => {
  afterEach(() => cleanupFetchMock())

  it('handles a successful GET response', async () => {
    routes({ 'GET /health': jsonResponse({ status: 'ok' }) })
    await expect(api.health()).resolves.toEqual({ status: 'ok' })
  })

  it('sends POST bodies as JSON to the right endpoint', async () => {
    let captured
    routes({
      'POST /api/v1/detection/analyze': (init) => {
        captured = { url: init.url, method: init.method, headers: init.headers, body: init.body }
        return jsonResponse({})
      },
    })
    await api.detect({ packet_count: 1 })
    expect(captured.method).toBe('POST')
    expect(captured.headers['Content-Type']).toContain('application/json')
    expect(JSON.parse(captured.body)).toEqual({ features: { packet_count: 1 } })
  })

  it('rejects with HTTP 400', async () => {
    routes({ 'GET /health': jsonResponse({ detail: 'Bad Request' }, 400) })
    await expect(api.health()).rejects.toMatchObject({ status: 400, message: 'Bad Request' })
  })

  it('rejects with HTTP 404', async () => {
    routes({ 'GET /health': jsonResponse({ detail: 'Not Found' }, 404) })
    await expect(api.health()).rejects.toMatchObject({ status: 404 })
  })

  it('rejects with HTTP 422 (detail array form)', async () => {
    routes({
      'POST /api/v1/risk/evaluate': jsonResponse(
        { detail: [{ loc: ['body', 'x'], msg: 'field required', type: 'missing' }] },
        422
      ),
    })
    await expect(api.risk({})).rejects.toMatchObject({ status: 422 })
  })

  it('rejects with HTTP 500', async () => {
    routes({ 'GET /health': jsonResponse({ detail: 'boom' }, 500) })
    await expect(api.health()).rejects.toMatchObject({ status: 500, message: 'boom' })
  })

  it('rejects when the API is unreachable', async () => {
    installFetchError()
    await expect(api.health()).rejects.toMatchObject({ status: 0, message: 'API unavailable' })
  })

  it('rejects with a timeout error when the API hangs', async () => {
    installFetchHang()
    await expect(request('/health', { method: 'GET', timeoutMs: 25 })).rejects.toMatchObject({
      status: 0,
      message: 'Request timed out',
    })
  })

  it('tolerates a malformed (non-JSON) success body', async () => {
    routes({ 'GET /health': textResponse('not-json', 200) })
    await expect(api.health()).resolves.toEqual(null)
  })

  it('throws an ApiError instance usable by UI error states', async () => {
    routes({ 'GET /health': jsonResponse({ detail: 'Nope' }, 500) })
    try {
      await api.health()
      expect.unreachable()
    } catch (err) {
      expect(err).toBeInstanceOf(ApiError)
      expect(err.status).toBe(500)
      expect(err.message).toBe('Nope')
    }
  })
})