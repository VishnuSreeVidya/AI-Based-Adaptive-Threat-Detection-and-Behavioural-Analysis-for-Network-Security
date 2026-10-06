import React, { useState } from 'react'
import { PageHead } from '../components/common/PageHead'
import { Card } from '../components/common/Card'
import { Badge } from '../components/common/Badge'
import { RiskBadge } from '../components/common/RiskBadge'
import { EmptyState, ErrorState, LoadingState } from '../components/common/States'
import { useApiRequest } from '../hooks/useApiRequest'
import { api } from '../services/api'
import { MONITORING_STATES, MONITORING_SCENARIOS, POLL_INTERVALS, DEFAULT_POLL_INTERVAL } from '../constants'
import { formatScore, formatTime } from '../utils/format'

const STATE_TONE = { RUNNING: 'low', PAUSED: 'medium', STOPPED: 'neutral' }

function RiskTrend({ events }) {
  const pts = events
    .map((e, i) => ({ i, risk: Number(e.refined_risk_score), cat: e.risk_category }))
    .filter((p) => Number.isFinite(p.risk))
  if (pts.length < 2) {
    return <EmptyState title="Insufficient data for visualization" hint="At least two monitoring windows with risk values are required to draw a trend." />
  }
  const W = 560
  const H = 160
  const padX = 10
  const padY = 16
  const max = Math.max(...pts.map((p) => p.risk), 100)
  const x = (i) => padX + (i / Math.max(pts.length - 1, 1)) * (W - padX * 2)
  const y = (v) => H - padY - (v / max) * (H - padY * 2)
  const path = pts.map((p, idx) => `${idx === 0 ? 'M' : 'L'} ${x(idx).toFixed(1)} ${y(p.risk).toFixed(1)}`).join(' ')
  return (
    <div>
      <svg viewBox={`0 0 ${W} ${H}`} width="100%" role="img" aria-label="Refined risk score across recent monitoring windows">
        <line x1={padX} y1={y(30)} x2={W - padX} y2={y(30)} stroke="var(--medium)" strokeDasharray="4 4" opacity="0.5" strokeWidth="1" />
        <line x1={padX} y1={y(70)} x2={W - padX} y2={y(70)} stroke="var(--high)" strokeDasharray="4 4" opacity="0.5" strokeWidth="1" />
        <path d={path} fill="none" stroke="var(--accent)" strokeWidth="2.5" />
        <line x1={padX} y1={y(0)} x2={padX} y2={y(100)} stroke="var(--border-strong)" />
      </svg>
      <div className="gauge__legend">
        <span style={{ color: 'var(--medium)' }}>Warning 30</span>
        <span style={{ color: 'var(--high)' }}>High 70</span>
        <span>Recent refined risk score</span>
      </div>
    </div>
  )
}

export function Monitoring() {
  const [poll, setPoll] = useState(DEFAULT_POLL_INTERVAL)
  const [actionBusy, setActionBusy] = useState(null)
  const [scenario, setScenario] = useState(MONITORING_SCENARIOS[0])

  const status = useApiRequest(() => api.monitoring.status(), { interval: poll })
  const events = useApiRequest(() => api.monitoring.events(), { interval: poll })

  const eventList = Array.isArray(events.data?.events) ? events.data.events : []

  const runAction = async (action) => {
    setActionBusy(action)
    try {
      await api.monitoring[action]()
    } catch {
      // A failed action is surfaced by re-fetching state below.
    } finally {
      setActionBusy(null)
      status.trigger()
      events.trigger()
    }
  }

  const runProcess = async () => {
    setActionBusy('process')
    try {
      await api.monitoring.process(scenario)
    } catch {
      // A failed process call is surfaced by re-fetching state below.
    } finally {
      setActionBusy(null)
      status.trigger()
      events.trigger()
    }
  }

  const state = status.data?.state
  const stateMeta = MONITORING_STATES[state]

  return (
    <div>
      <PageHead
        title="Continuous Monitoring"
        desc="Control and observation of the Phase 9 monitoring orchestrator over REST. Light polling only — the interval is configurable."
      />

      <Card title="Monitoring Controls" sub="POST /api/v1/monitoring/(start|pause|resume|stop|process)">
        <div className="mon-controls">
          <button type="button" className="btn btn--primary" disabled={actionBusy !== null || state === 'RUNNING'} onClick={() => runAction('start')}>
            {actionBusy === 'start' ? 'Starting…' : 'START'}
          </button>
          <button type="button" className="btn" disabled={actionBusy !== null || state !== 'RUNNING'} onClick={() => runAction('pause')}>
            {actionBusy === 'pause' ? 'Pausing…' : 'PAUSE'}
          </button>
          <button type="button" className="btn" disabled={actionBusy !== null || state !== 'PAUSED'} onClick={() => runAction('resume')}>
            {actionBusy === 'resume' ? 'Resuming…' : 'RESUME'}
          </button>
          <button type="button" className="btn btn--danger" disabled={actionBusy !== null || state === 'STOPPED'} onClick={() => runAction('stop')}>
            {actionBusy === 'stop' ? 'Stopping…' : 'STOP'}
          </button>
          <label className="field__label" htmlFor="process-scenario">Scenario</label>
          <select id="process-scenario" className="select poll-select" value={scenario} onChange={(e) => setScenario(e.target.value)}>
            {MONITORING_SCENARIOS.map((s) => (
              <option key={s} value={s}>{s}</option>
            ))}
          </select>
          <button
            type="button"
            className="btn btn--primary"
            disabled={actionBusy !== null || (state !== 'RUNNING' && state !== 'PAUSED')}
            onClick={runProcess}
          >
            {actionBusy === 'process' ? 'Processing…' : 'PROCESS'}
          </button>
          <span className="topbar__spacer" />
          <label className="field__label" htmlFor="poll-interval">Poll interval</label>
          <select id="poll-interval" className="select poll-select" value={poll} onChange={(e) => setPoll(Number(e.target.value))}>
            {POLL_INTERVALS.map((p) => (
              <option key={p.value} value={p.value}>{p.label}</option>
            ))}
          </select>
        </div>
      </Card>

      <div className="grid grid--3" style={{ marginTop: 14 }}>
        <Card className="summary__card" pad>
          <div className="summary__label">Monitoring state</div>
          <div className="summary__value">
            <Badge tone={STATE_TONE[state] || 'neutral'}>{stateMeta ? stateMeta.label : 'unknown'}</Badge>
          </div>
          <div className="summary__sub">{state ? `state=${state}` : 'fetching…'}</div>
        </Card>
        <Card className="summary__card" pad>
          <div className="summary__label">Event count</div>
          <div className="summary__value mono">{status.data ? status.data.events_count : '—'}</div>
          <div className="summary__sub">collected telemetry events</div>
        </Card>
        <Card className="summary__card" pad>
          <div className="summary__label">Analysis results</div>
          <div className="summary__value mono">{status.data ? status.data.results_count : '—'}</div>
          <div className="summary__sub">completed monitoring windows</div>
        </Card>
      </div>

      {status.error ? (
        <div style={{ marginTop: 14 }}>
          <ErrorState error={status.error} onRetry={status.retry} />
        </div>
      ) : null}

      <div style={{ marginTop: 14 }}>
        <Card title="Recent Telemetry / Timeline" sub={`GET /api/v1/monitoring/events · ${eventList.length} event(s)`}>
          {events.loading && eventList.length === 0 ? <LoadingState label="Loading monitoring events…" skeleton /> : null}
          {events.error && eventList.length === 0 ? <ErrorState error={events.error} onRetry={events.retry} /> : null}
          {!events.loading && !events.error && eventList.length === 0 ? (
            <EmptyState title="No monitoring events" hint="The Phase 11 API currently surfaces completed analysis windows. Start monitoring and windows will appear here once the orchestrator provides them." />
          ) : null}
          {eventList.length > 0 ? (
            <div>
              <div className="table-wrap">
                <table className="table">
                  <thead>
                    <tr>
                      <th>Time</th>
                      <th>Window</th>
                      <th>MP</th>
                      <th>AN</th>
                      <th>Risk</th>
                      <th>Category</th>
                      <th>Decision</th>
                    </tr>
                  </thead>
                  <tbody>
                    {eventList.map((e, i) => (
                      <tr key={e.window_id || i}>
                        <td className="mono">{formatTime(e.timestamp)}</td>
                        <td className="mono">{e.window_id || '—'}</td>
                        <td className="mono">{typeof e.malicious_probability === 'number' ? e.malicious_probability.toFixed(3) : '—'}</td>
                        <td className="mono">{typeof e.anomaly_score === 'number' ? e.anomaly_score.toFixed(3) : '—'}</td>
                        <td className="mono">{typeof e.refined_risk_score === 'number' ? formatScore(e.refined_risk_score) : '—'}</td>
                        <td><RiskBadge value={e.risk_category}>{e.risk_category || '—'}</RiskBadge></td>
                        <td>{e.decision || '—'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <div style={{ marginTop: 14 }}>
                <Card title="Risk Over Recent Windows" pad>
                  <RiskTrend events={eventList} />
                </Card>
              </div>
            </div>
          ) : null}
          {eventList.length === 0 && status.data?.state === 'RUNNING' && !events.loading ? (
            <div className="notice notice--info" style={{ margin: '12px 12px' }}>
              Monitoring state is RUNNING. Completed analysis windows will be listed here when the orchestrator
              produces them.
            </div>
          ) : null}
        </Card>
      </div>
    </div>
  )
}

export default Monitoring