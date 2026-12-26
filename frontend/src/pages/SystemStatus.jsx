import React, { useState } from 'react'
import { PageHead } from '../components/common/PageHead'
import { Card } from '../components/common/Card'
import { Badge } from '../components/common/Badge'
import { ErrorState, LoadingState } from '../components/common/States'
import { useApiRequest } from '../hooks/useApiRequest'
import { api, API_BASE_URL } from '../services/api'

const ENDPOINTS = [
  { method: 'GET', path: '/health', label: 'System health check', probe: 'health' },
  { method: 'GET', path: '/', label: 'API root', probe: 'root' },
  { method: 'GET', path: '/api/v1/monitoring/status', label: 'Monitoring status', probe: 'monitoring' },
  { method: 'GET', path: '/api/v1/monitoring/events', label: 'Monitoring events (full feed)', probe: 'events' },
  { method: 'GET', path: '/api/v1/threats', label: 'Threat knowledge base', probe: 'threats' },
  { method: 'GET', path: '/api/v1/monitoring/active', label: 'Active monitoring list' },
  { method: 'GET', path: '/api/v1/monitoring/history', label: 'Monitoring blocked history' },
  { method: 'GET', path: '/api/v1/monitoring/timeline', label: 'Incident timeline' },
  { method: 'GET', path: '/api/v1/monitoring/activities', label: 'Tracked activities' },
  { method: 'GET', path: '/api/v1/monitoring/activities/{activity_id}', label: 'Activity detail & backtracking' },
  { method: 'GET', path: '/api/v1/monitoring/alerts', label: 'Behaviour-change alerts' },
  { method: 'GET', path: '/api/v1/monitoring/alerts/{alert_id}', label: 'Alert detail' },
  { method: 'GET', path: '/api/v1/monitoring/review/{window_id}', label: 'Window behaviour analysis report' },
  { method: 'GET', path: '/api/v1/threats/learning', label: 'Controlled learning history' },
  { method: 'POST', path: '/api/v1/detection/analyze', label: 'Threat detection analysis' },
  { method: 'POST', path: '/api/v1/risk/evaluate', label: 'Adaptive risk evaluation' },
  { method: 'POST', path: '/api/v1/behaviour/analyze', label: 'Behaviour analysis' },
  { method: 'POST', path: '/api/v1/behaviour/sandbox', label: 'Sandbox simulation' },
  { method: 'POST', path: '/api/v1/sandbox/verify', label: 'Linked sandbox verification' },
  { method: 'POST', path: '/api/v1/monitoring/start', label: 'Start monitoring' },
  { method: 'POST', path: '/api/v1/monitoring/pause', label: 'Pause monitoring' },
  { method: 'POST', path: '/api/v1/monitoring/resume', label: 'Resume monitoring' },
  { method: 'POST', path: '/api/v1/monitoring/stop', label: 'Stop monitoring' },
  { method: 'POST', path: '/api/v1/monitoring/source', label: 'Select monitoring source' },
  { method: 'POST', path: '/api/v1/monitoring/process', label: 'Process one monitoring window' },
  { method: 'POST', path: '/api/v1/monitoring/action', label: 'Record review action (ALLOW/VERIFY/BLOCK)' },
  { method: 'POST', path: '/api/v1/monitoring/verify', label: 'Verify monitoring window' },
  { method: 'POST', path: '/api/v1/monitoring/alerts/{alert_id}/acknowledge', label: 'Acknowledge alert' },
  { method: 'POST', path: '/api/v1/monitoring/alerts/{alert_id}/resolve', label: 'Resolve alert' },
  { method: 'POST', path: '/api/v1/monitoring/alerts/{alert_id}/reopen', label: 'Reopen alert' },
  { method: 'POST', path: '/api/v1/threats/{candidate_id}/review', label: 'Human TKB candidate review' },
  { method: 'POST', path: '/api/v1/threats/{candidate_id}/approve-for-learning', label: 'Approve verified threat for learning' },
]

function isProbeHealthy(probeKey, probeState) {
  if (!probeState || probeState.error || !probeState.data) return false
  if (probeKey === 'health') return probeState.data.status === 'ok'
  if (probeKey === 'root') return probeState.data.status === 'running'
  return true
}

export function SystemStatus() {
  const health = useApiRequest(() => api.health())
  const root = useApiRequest(() => api.root())
  const monitoring = useApiRequest(() => api.monitoring.status())
  const events = useApiRequest(() => api.monitoring.events())
  const threats = useApiRequest(() => api.threats())
  const [showDetails, setShowDetails] = useState(false)

  const probes = { health, root, monitoring, events, threats }
  const refreshAll = () => {
    health.retry()
    root.retry()
    monitoring.retry()
    events.retry()
    threats.retry()
  }

  const backendOk = isProbeHealthy('health', health)
  const monitoringOk = isProbeHealthy('monitoring', monitoring)
  const threatsOk = isProbeHealthy('threats', threats)
  const anyInitialLoading = Object.values(probes).some((p) => p.loading && !p.data && !p.error)

  const recovery = monitoring.data?.runtime_state?.recovery || null
  const activeSource = monitoring.data?.source || null

  const friendlyError = (err) => {
    if (!err) return null
    if (err.status === 0) return 'The backend could not be reached. Make sure the API server is running.'
    return 'The service responded with an error. Expand technical details for more information.'
  }

  const technicalErrors = [
    health.error ? { label: 'GET /health', detail: health.error.message, status: health.error.status } : null,
    root.error ? { label: 'GET /', detail: root.error.message, status: root.error.status } : null,
    monitoring.error ? { label: 'GET /api/v1/monitoring/status', detail: monitoring.error.message, status: monitoring.error.status } : null,
    events.error ? { label: 'GET /api/v1/monitoring/events', detail: events.error.message, status: events.error.status } : null,
    threats.error ? { label: 'GET /api/v1/threats', detail: threats.error.message, status: threats.error.status } : null,
  ].filter(Boolean)

  const endpointStatusBadge = (entry) => {
    if (!entry.probe) {
      return <Badge tone="neutral">Not checked</Badge>
    }
    const source = probes[entry.probe]
    if (!source) return <Badge tone="neutral">Not checked</Badge>
    if (source.error) return <Badge tone="high">Unavailable</Badge>
    if (source.loading && !source.data) return <Badge tone="neutral">Checking...</Badge>
    if (!source.data) return <Badge tone="neutral">Not checked</Badge>
    return isProbeHealthy(entry.probe, source)
      ? <Badge tone="low">Available</Badge>
      : <Badge tone="medium">Unexpected response</Badge>
  }

  return (
    <div>
      <PageHead
        title="System / API Status"
        desc={`Read-only status checks against ${API_BASE_URL}. Only five safe GET endpoints are probed automatically; all other endpoints are listed honestly as not checked.`}
        actions={
          <button type="button" className="btn btn--ghost" onClick={refreshAll}>
            Refresh status
          </button>
        }
      />

      <div className="grid grid--4">
        <Card className="summary__card" pad>
          <div className="summary__label">Backend Health</div>
          <div className="summary__value">
            {health.loading && !health.data && !health.error
              ? <Badge tone="neutral">Checking...</Badge>
              : backendOk
                ? <Badge tone="low">Healthy</Badge>
                : health.data && !health.error
                  ? <Badge tone="medium">Unexpected</Badge>
                  : <Badge tone="high">Unavailable</Badge>}
          </div>
          <div className="summary__sub">
            {backendOk
              ? 'GET /health returned status: ok.'
              : friendlyError(health.error) || (health.data ? 'Health response did not report status: ok.' : 'Health check not available.')}
          </div>
        </Card>
        <Card className="summary__card" pad>
          <div className="summary__label">Monitoring Status</div>
          <div className="summary__value">
            {monitoring.loading && !monitoring.data && !monitoring.error
              ? <Badge tone="neutral">Checking...</Badge>
              : monitoringOk
                ? <Badge tone={monitoring.data.state === 'RUNNING' ? 'low' : monitoring.data.state === 'PAUSED' ? 'medium' : 'neutral'}>{monitoring.data.state}</Badge>
                : <Badge tone="high">Unavailable</Badge>}
          </div>
          <div className="summary__sub">
            {monitoringOk
              ? `Source: ${activeSource?.label || monitoring.data.source_type || 'controlled'}. State: ${String(monitoring.data.state).toLowerCase()}.`
              : friendlyError(monitoring.error) || 'Monitoring status not available.'}
          </div>
        </Card>
        <Card className="summary__card" pad>
          <div className="summary__label">Threat Knowledge Base</div>
          <div className="summary__value">
            {threats.loading && !threats.data && !threats.error
              ? <Badge tone="neutral">Checking...</Badge>
              : threatsOk
                ? <Badge tone="low">Available</Badge>
                : <Badge tone="high">Unavailable</Badge>}
          </div>
          <div className="summary__sub">
            {threatsOk
              ? `${Array.isArray(threats.data.candidates) ? threats.data.candidates.length : 0} candidates, ${Array.isArray(threats.data.verified) ? threats.data.verified.length : 0} verified.`
              : friendlyError(threats.error) || 'TKB status not available.'}
          </div>
        </Card>
        <Card className="summary__card" pad>
          <div className="summary__label">Runtime Recovery</div>
          <div className="summary__value">
            {monitoring.loading && !monitoring.data && !monitoring.error
              ? <Badge tone="neutral">Checking...</Badge>
              : !monitoringOk
                ? <Badge tone="high">Unavailable</Badge>
                : recovery?.restored
                  ? <Badge tone={recovery.source_fallback ? 'medium' : 'low'}>Restored</Badge>
                  : <Badge tone="neutral">{recovery?.status || 'Unknown'}</Badge>}
          </div>
          <div className="summary__sub">
            {monitoringOk
              ? (recovery?.detail || 'No runtime recovery details reported.')
              : 'Requires monitoring status endpoint.'}
          </div>
        </Card>
      </div>

      <div className="section-spacer">
        <Card title="Endpoint Inventory" sub={`${ENDPOINTS.length} backend routes (5 directly probed, ${ENDPOINTS.length - 5} not checked)`}>
          {anyInitialLoading ? <LoadingState label="Checking probed GET endpoints..." /> : null}
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>Service</th>
                  <th>Method / Type</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody>
                {ENDPOINTS.map((e) => (
                  <tr key={`${e.method}-${e.path}`}>
                    <td>
                      <div style={{ fontWeight: 500, color: 'var(--text)' }}>{e.label}</div>
                      <div className="mono" style={{ fontSize: 11, color: 'var(--text-dim)', marginTop: 3 }}>{e.path}</div>
                    </td>
                    <td className="mono" style={{ color: 'var(--text-muted)' }}>
                      {e.probe ? 'GET (probed)' : e.method === 'GET' ? 'GET (not probed)' : 'POST (action)'}
                    </td>
                    <td>{endpointStatusBadge(e)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="notice notice--info" style={{ marginTop: 14 }}>
            <span>Each probed row reflects its own live GET request. Unprobed GET routes and POST action endpoints are never inferred from another endpoint and remain marked &ldquo;Not checked&rdquo;.</span>
          </div>

          {technicalErrors.length > 0 ? (
            <div style={{ marginTop: 14 }}>
              <button type="button" className="btn btn--ghost" onClick={() => setShowDetails((v) => !v)}>
                {showDetails ? 'Hide technical details' : 'Show technical details'}
              </button>
              {showDetails ? (
                <div className="mono-block" style={{ marginTop: 10 }}>
                  {technicalErrors.map((e, i) => (
                    <div key={i} style={{ marginBottom: i < technicalErrors.length - 1 ? 10 : 0 }}>
                      <strong>{e.label}:</strong> {e.status === 0 ? 'Connection error' : `HTTP ${e.status}`} — {e.detail}
                    </div>
                  ))}
                </div>
              ) : null}
            </div>
          ) : null}

          {!backendOk && !health.loading ? (
            <div style={{ marginTop: 14 }}>
              <ErrorState message="Backend connection unavailable. Start the API server and refresh this page." onRetry={refreshAll} />
            </div>
          ) : null}
        </Card>
      </div>
    </div>
  )
}

export default SystemStatus
