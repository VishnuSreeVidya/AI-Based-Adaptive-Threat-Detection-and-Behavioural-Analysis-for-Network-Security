import React from 'react'
import { PageHead } from '../components/common/PageHead'
import { Card } from '../components/common/Card'
import { Badge } from '../components/common/Badge'
import { ErrorState, LoadingState } from '../components/common/States'
import { useApiRequest } from '../hooks/useApiRequest'
import { api, API_BASE_URL } from '../services/api'

const ENDPOINTS = [
  { method: 'GET', path: '/health', live: true },
  { method: 'GET', path: '/', live: true },
  { method: 'POST', path: '/api/v1/detection/analyze' },
  { method: 'POST', path: '/api/v1/risk/evaluate' },
  { method: 'POST', path: '/api/v1/behaviour/analyze' },
  { method: 'POST', path: '/api/v1/behaviour/sandbox' },
  { method: 'GET', path: '/api/v1/monitoring/status', live: true },
  { method: 'POST', path: '/api/v1/monitoring/start' },
  { method: 'POST', path: '/api/v1/monitoring/pause' },
  { method: 'POST', path: '/api/v1/monitoring/stop' },
  { method: 'GET', path: '/api/v1/monitoring/events', live: true },
  { method: 'GET', path: '/api/v1/threats', live: true },
]

export function SystemStatus() {
  const health = useApiRequest(() => api.health())
  const monitoring = useApiRequest(() => api.monitoring.status())
  const threats = useApiRequest(() => api.threats())

  const passthrough = [health, monitoring, threats]

  return (
    <div>
      <PageHead
        title="System / API Status"
        desc="Live reachability of the Phase 11 FastAPI endpoints. Only safe GET endpoints are probed; POST endpoints are listed for reference and are not invoked here."
      />

      <div className="grid grid--3">
        <Card className="summary__card" pad>
          <div className="summary__label">API Base URL</div>
          <div className="summary__value mono" style={{ fontSize: 16 }}>{API_BASE_URL}</div>
          <div className="summary__sub">configured via VITE_API_BASE_URL</div>
        </Card>
        <Card className="summary__card" pad>
          <div className="summary__label">API Health</div>
          <div className="summary__value">
            {health.error ? <Badge tone="high">Unavailable</Badge> : health.data ? <Badge tone="low">OK</Badge> : <Badge tone="neutral">Checking…</Badge>}
          </div>
          <div className="summary__sub">{health.error ? health.error.message : 'GET /health'}</div>
        </Card>
        <Card className="summary__card" pad>
          <div className="summary__label">Monitoring State</div>
          <div className="summary__value">
            {monitoring.data ? <Badge tone={monitoring.data.state === 'RUNNING' ? 'low' : monitoring.data.state === 'PAUSED' ? 'medium' : 'neutral'}>{monitoring.data.state}</Badge> : (monitoring.error ? <Badge tone="high">Unavailable</Badge> : <Badge tone="neutral">Checking…</Badge>)}
          </div>
          <div className="summary__sub">GET /api/v1/monitoring/status</div>
        </Card>
      </div>

      <div style={{ marginTop: 14 }}>
        <Card title="Endpoint Reachability" sub="read-only probes listed below">
          {passthrough.some((r) => r.loading && !r.data) ? <LoadingState label="Probing endpoints…" skeleton /> : null}
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>Method</th>
                  <th>Path</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody>
                {ENDPOINTS.map((e) => {
                  const live = e.live ? { health, monitoring, threats }[e.path === '/health' || e.path === '/' ? 'health' : e.path.includes('monitoring') ? 'monitoring' : 'threats'] : null
                  let statusNode = null
                  if (!e.live) {
                    statusNode = <Badge tone="neutral">not probed</Badge>
                  } else if (live.error) {
                    statusNode = <Badge tone="high">unavailable</Badge>
                  } else if (live.loading) {
                    statusNode = <Badge tone="neutral">checking…</Badge>
                  } else {
                    statusNode = <Badge tone="low">reachable</Badge>
                  }
                  return (
                    <tr key={e.path}>
                      <td className="mono" style={{ color: 'var(--accent)' }}>{e.method}</td>
                      <td className="mono">{e.path}</td>
                      <td>{statusNode}</td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
          {health.error && threats.error ? (
            <div style={{ marginTop: 10 }}>
              <ErrorState error={health.error} onRetry={() => { health.retry(); monitoring.retry(); threats.retry() }} />
            </div>
          ) : null}
        </Card>
      </div>
    </div>
  )
}

export default SystemStatus