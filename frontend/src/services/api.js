/**
 * Central API service layer.
 *
 * All backend calls in the dashboard go through this module so that raw
 * fetch/axios usage is never scattered across components.
 */

const DEFAULT_BASE_URL = 'http://127.0.0.1:8001'

export const API_BASE_URL = import.meta.env.VITE_API_BASE_URL || DEFAULT_BASE_URL

export const DEFAULT_TIMEOUT_MS = 10000

export class ApiError extends Error {
  constructor(message, status = 0, payload = null) {
    super(message)
    this.name = 'ApiError'
    this.status = status
    this.payload = payload
  }
}

function detailMessage(payload, status) {
  if (payload && typeof payload.detail === 'string') return payload.detail
  if (payload && payload.detail) return JSON.stringify(payload.detail)
  if (payload && payload.message) return payload.message
  return `Request failed (HTTP ${status})`
}

export async function request(path, { method = 'GET', body, timeoutMs = DEFAULT_TIMEOUT_MS } = {}) {
  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), timeoutMs)

  let response
  try {
    response = await fetch(`${API_BASE_URL}${path}`, {
      method,
      headers: body !== undefined ? { 'Content-Type': 'application/json' } : undefined,
      body: body !== undefined ? JSON.stringify(body) : undefined,
      signal: controller.signal,
    })
  } catch (err) {
    if (err && err.name === 'AbortError') {
      throw new ApiError('Request timed out', 0)
    }
    throw new ApiError('API unavailable', 0)
  } finally {
    clearTimeout(timer)
  }

  let payload = null
  try {
    payload = await response.json()
  } catch {
    payload = null
  }

  if (!response.ok) {
    throw new ApiError(detailMessage(payload, response.status), response.status, payload)
  }
  return payload
}

export const api = {
  root: () => request('/'),
  health: () => request('/health'),

  detect: (features = {}) =>
    request('/api/v1/detection/analyze', { method: 'POST', body: { features } }),

  risk: (payload) => request('/api/v1/risk/evaluate', { method: 'POST', body: payload }),

  behaviour: (payload) =>
    request('/api/v1/behaviour/sandbox', { method: 'POST', body: payload }),

  // Stage 4: controlled sandbox verification linked to a window or TKB candidate.
  verifySandbox: (payload) =>
    request('/api/v1/sandbox/verify', { method: 'POST', body: payload }),

  monitoring: {
    status: () => request('/api/v1/monitoring/status'),
    start: () => request('/api/v1/monitoring/start', { method: 'POST' }),
    pause: () => request('/api/v1/monitoring/pause', { method: 'POST' }),
    resume: () => request('/api/v1/monitoring/resume', { method: 'POST' }),
    stop: () => request('/api/v1/monitoring/stop', { method: 'POST' }),
    process: (scenario = 'NORMAL') =>
      request('/api/v1/monitoring/process', { method: 'POST', body: { scenario } }),
    source: (payload) =>
      request('/api/v1/monitoring/source', { method: 'POST', body: payload }),
    events: () => request('/api/v1/monitoring/events'),
    // ACTIVE MONITORING vs SECURITY / MONITORING HISTORY split.
    active: () => request('/api/v1/monitoring/active'),
    history: () => request('/api/v1/monitoring/history'),
    // Read-only chronological merge of monitoring windows + behaviour alerts.
    timeline: (limit = 200) =>
      request(`/api/v1/monitoring/timeline?limit=${encodeURIComponent(limit)}`),
    // Behaviour Analysis Report + user decisions (ALLOW | VERIFY | BLOCK).
    review: (windowId) =>
      request(`/api/v1/monitoring/review/${encodeURIComponent(windowId)}`),
    action: (windowId, action) =>
      request('/api/v1/monitoring/action', { method: 'POST', body: { window_id: windowId, action } }),
    verify: (windowId) =>
      request('/api/v1/monitoring/verify', { method: 'POST', body: { window_id: windowId, action: 'VERIFY' } }),
    // CORE IDEA 2: tracked activities + post-ALLOW behaviour-change alerts.
    activities: () => request('/api/v1/monitoring/activities'),
    activity: (activityId) =>
      request(`/api/v1/monitoring/activities/${encodeURIComponent(activityId)}`),
    alerts: () => request('/api/v1/monitoring/alerts'),
    alert: (alertId) =>
      request(`/api/v1/monitoring/alerts/${encodeURIComponent(alertId)}`),
    acknowledgeAlert: (alertId, payload = {}) =>
      request(`/api/v1/monitoring/alerts/${encodeURIComponent(alertId)}/acknowledge`, {
        method: 'POST',
        body: payload,
      }),
    resolveAlert: (alertId, payload = {}) =>
      request(`/api/v1/monitoring/alerts/${encodeURIComponent(alertId)}/resolve`, {
        method: 'POST',
        body: payload,
      }),
    reopenAlert: (alertId, payload = {}) =>
      request(`/api/v1/monitoring/alerts/${encodeURIComponent(alertId)}/reopen`, {
        method: 'POST',
        body: payload,
      }),
  },

  threats: () => request('/api/v1/threats'),
  reviewThreat: (candidateId, payload) =>
    request(`/api/v1/threats/${encodeURIComponent(candidateId)}/review`, {
      method: 'POST',
      body: payload,
    }),
  learning: () => request('/api/v1/threats/learning'),
  approveThreatForLearning: (candidateId, payload) =>
    request(`/api/v1/threats/${encodeURIComponent(candidateId)}/approve-for-learning`, {
      method: 'POST',
      body: payload,
    }),
}