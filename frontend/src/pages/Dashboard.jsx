import React, { useEffect, useState } from 'react'
import { PageHead } from '../components/common/PageHead'
import { Card } from '../components/common/Card'
import { Badge } from '../components/common/Badge'
import { RiskBadge } from '../components/common/RiskBadge'
import { LoadingState, ErrorState, EmptyState } from '../components/common/States'
import { useApiRequest } from '../hooks/useApiRequest'
import { api } from '../services/api'
import { FEATURE_LABELS, MONITORING_STATES } from '../constants'
import { formatScore, formatTime, humanizeKey } from '../utils/format'

const DETECTION_TONE = {
  NORMAL: 'low',
  SUSPICIOUS: 'medium',
  ANOMALOUS: 'high',
  'KNOWN ATTACK': 'high',
  UNKNOWN: 'info',
}

function detectionTone(status) {
  return DETECTION_TONE[String(status || '').toUpperCase()] || 'info'
}

function formatDateTime(value) {
  const n = Number(value)
  if (!Number.isFinite(n) || n <= 0) return 'Not recorded'
  return new Date(n * 1000).toLocaleString('en-GB', { hour12: false })
}

function firstValue(...values) {
  return values.find((v) => v !== null && v !== undefined && v !== '')
}

function numOrDash(value, digits = 3) {
  const n = Number(value)
  return Number.isFinite(n) ? n.toFixed(digits) : '—'
}

function formatDecisionDisplay(value) {
  if (typeof value !== 'string') return value
  return value.replace(/\s*\/\s*/g, ' / ')
}

const DASHBOARD_REVIEW_ACTIONS = ['ALLOW', 'VERIFY', 'BLOCK']
const DASHBOARD_ACTION_CLASS = {
  ALLOW: 'btn btn--primary',
  VERIFY: 'btn btn--ghost',
  BLOCK: 'btn btn--danger',
}

function AlertDetailModal({
  record,
  alertDetail,
  loading,
  error,
  actionError,
  confirmation,
  busyAction,
  updated,
  onClose,
  onRetry,
  onAction,
  onRetryAction,
}) {
  if (!record) return null

  const merged = { ...record, ...(alertDetail || {}) }
  const change = alertDetail?.behaviour_change || record.linkedAlert?.behaviour_change || {}
  const detectionStatus = firstValue(alertDetail?.detection_status, record.detection_status, '—')
  const riskLevel = firstValue(alertDetail?.risk_level, alertDetail?.risk_category, record.risk_category, '—')
  const riskScore = firstValue(alertDetail?.risk_score, alertDetail?.refined_risk_score, record.refined_risk_score)
  const timestamp = firstValue(alertDetail?.timestamp, record.timestamp, alertDetail?.created_at, record.linkedAlert?.created_at)
  const scenario = firstValue(alertDetail?.source_scenario, record.scenario, alertDetail?.activity_id, record.activity_id, 'Not recorded')
  const evidence = [
    ['Window ID', merged.window_id || '—'],
    ['Timestamp', formatDateTime(timestamp)],
    ['Activity / scenario', scenario],
    ['Behaviour deviation', numOrDash(firstValue(alertDetail?.behaviour_deviation_score, alertDetail?.behaviour_deviation, change.deviation_after))],
    ['Anomaly score', numOrDash(alertDetail?.anomaly_score)],
    ['Malicious probability', numOrDash(alertDetail?.malicious_probability)],
    ['Classification', alertDetail?.classification || '—'],
    ['Decision', alertDetail?.decision || '—'],
  ]
  const reasons = Array.isArray(alertDetail?.reasons) ? alertDetail.reasons : []
  const featureChanges = Array.isArray(alertDetail?.baseline_comparison)
    ? alertDetail.baseline_comparison
    : Array.isArray(change.feature_changes) ? change.feature_changes : []
  const behaviouralFeatures = alertDetail?.behavioural_features && typeof alertDetail.behavioural_features === 'object'
    ? Object.entries(alertDetail.behavioural_features)
    : []
  const indicators = Array.isArray(alertDetail?.suspicious_indicators) ? alertDetail.suspicious_indicators : []
  const hasBehaviourEvidence = reasons.length > 0 || featureChanges.length > 0 || behaviouralFeatures.length > 0 || indicators.length > 0
  const allowedActions = Array.isArray(alertDetail?.allowed_actions)
    ? alertDetail.allowed_actions.map((action) => String(action).toUpperCase()).filter((action) => DASHBOARD_REVIEW_ACTIONS.includes(action))
    : []
  const reviewState = String(firstValue(alertDetail?.list_status, record.user_review?.list_status, '')).toUpperCase()
  const reviewComplete = ['ALLOWED', 'BLOCKED', 'VERIFIED'].includes(reviewState)
  const reviewActions = reviewComplete ? [] : allowedActions

  return (
    <div
      className="modal-overlay"
      onClick={(e) => { if (e.target === e.currentTarget) onClose() }}
    >
      <div
        className="modal"
        role="dialog"
        aria-modal="true"
        aria-label="Security alert details"
        data-testid="dashboard-alert-detail"
      >
        <header className="modal__head">
          <div className="modal__head-text">
            <div className="modal__title">Security Alert Details</div>
            <div className="modal__sub mono">
              {merged.window_id ? `window ${merged.window_id}` : 'window ID unavailable'}
              {merged.alert_id ? ` · ${merged.alert_id}` : ''}
            </div>
          </div>
          <button type="button" className="btn btn--ghost modal__close" title="Close alert details" onClick={onClose}>×</button>
        </header>

        <div className="modal__body">
          {loading ? <LoadingState label="Loading alert evidence..." /> : null}
          {!loading && error ? <ErrorState error={error} onRetry={onRetry} /> : null}
          {!loading && !error ? (
            <>
              <section className="report__section">
                <div className="report__section-title">Record summary</div>
                <div className="report__stats">
                  <div className="report__stat">
                    <div className="report__stat-label">Detection category</div>
                    <div className="report__stat-value"><Badge tone={detectionTone(detectionStatus)}>{detectionStatus}</Badge></div>
                  </div>
                  <div className="report__stat">
                    <div className="report__stat-label">Risk level</div>
                    <div className="report__stat-value"><RiskBadge value={riskLevel}>{riskLevel}</RiskBadge></div>
                  </div>
                  <div className="report__stat">
                    <div className="report__stat-label">Risk score</div>
                    <div className="report__stat-value mono">{Number.isFinite(Number(riskScore)) ? formatScore(Number(riskScore)) : '—'}</div>
                  </div>
                </div>
                <div className="report__panel">
                  {evidence.map(([label, value]) => (
                    <div className="kv" key={label}>
                      <span className="kv__key">{label}</span>
                      <span className="kv__value">{value}</span>
                    </div>
                  ))}
                </div>
              </section>

              <section className="report__section">
                <div className="report__section-title">Behavioural evidence</div>
                {hasBehaviourEvidence ? (
                  <>
                    {reasons.length > 0 ? (
                      <ul className="report__list">
                        {reasons.map((reason, i) => <li key={`${reason}-${i}`}>{reason}</li>)}
                      </ul>
                    ) : null}
                    {featureChanges.length > 0 ? (
                      <div className="table-wrap">
                        <table className="table report__table">
                          <thead>
                            <tr>
                              <th>Feature</th>
                              <th>Baseline</th>
                              <th>Current</th>
                              <th>Change</th>
                            </tr>
                          </thead>
                          <tbody>
                            {featureChanges.map((row) => (
                              <tr key={`${row.feature}-${row.current_value}`}>
                                <td>{FEATURE_LABELS[row.feature] || humanizeKey(row.feature || 'unknown')}</td>
                                <td className="mono">{numOrDash(firstValue(row.baseline_value, row.baseline_mean), 2)}</td>
                                <td className="mono">{numOrDash(row.current_value, 2)}</td>
                                <td className="mono">{numOrDash(firstValue(row.absolute_change, row.absolute_difference), 2)}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    ) : null}
                    {behaviouralFeatures.length > 0 ? (
                      <div className="report__panel">
                        {behaviouralFeatures.map(([key, value]) => (
                          <div className="kv" key={key}>
                            <span className="kv__key">{FEATURE_LABELS[key] || humanizeKey(key)}</span>
                            <span className="kv__value">{typeof value === 'object' ? JSON.stringify(value) : String(value)}</span>
                          </div>
                        ))}
                      </div>
                    ) : null}
                    {indicators.length > 0 ? (
                      <ul className="report__list">
                        {indicators.map((item, index) => (
                          <li key={`${item?.feature || item?.label || 'indicator'}-${index}`}>
                            {typeof item === 'string' ? item : `${item?.feature || item?.label || 'Indicator'}${item?.contribution !== undefined ? `: ${item.contribution}` : ''}`}
                          </li>
                        ))}
                      </ul>
                    ) : null}
                  </>
                ) : (
                  <EmptyState title="No behavioural evidence recorded" hint="This record does not include additional evidence fields." />
                )}
              </section>

              {alertDetail?.recommendation ? (
                <section className="report__section">
                  <div className="report__section-title">Recommended action</div>
                  <div className="notice notice--info">
                    <strong>{alertDetail.recommendation}</strong>
                    {alertDetail.recommendation_detail ? <div>{alertDetail.recommendation_detail}</div> : null}
                  </div>
                </section>
              ) : null}

              <section className="report__section">
                <div className="report__section-title">Monitoring review</div>
                <div className="notice notice--info">
                  These actions apply to the monitoring window. They do not mark a Threat Knowledge Base candidate as human-verified.
                </div>
                {confirmation ? (
                  <div className="notice notice--info" role="status" style={{ marginTop: 10 }}>
                    <strong>{updated ? 'Monitoring updated.' : confirmation.message}</strong>
                    {updated && confirmation.message ? <div>{confirmation.message}</div> : null}
                    {confirmation.notice ? <div>{confirmation.notice}</div> : null}
                  </div>
                ) : null}
                {actionError ? (
                  <div style={{ marginTop: 10 }}>
                    <ErrorState error={actionError} onRetry={onRetryAction} />
                  </div>
                ) : null}
                {reviewActions.length > 0 ? (
                  <div className="modal__foot-actions" style={{ marginTop: 12 }}>
                    {reviewActions.map((action) => (
                      <button
                        key={action}
                        type="button"
                        className={DASHBOARD_ACTION_CLASS[action]}
                        disabled={Boolean(busyAction)}
                        onClick={() => onAction(action)}
                      >
                        {busyAction === action ? `${action}...` : action}
                      </button>
                    ))}
                  </div>
                ) : (
                  <div className="muted" style={{ marginTop: 10 }}>
                    {reviewComplete ? `This window already has a ${reviewState} monitoring decision.` : 'No monitoring action is available for this window.'}
                  </div>
                )}
                {busyAction ? <LoadingState label={`Submitting ${busyAction} action...`} /> : null}
              </section>
            </>
          ) : null}
        </div>

        <footer className="modal__foot">
          <div className="modal__foot-actions">
            <button type="button" className="btn" onClick={onClose}>CLOSE</button>
          </div>
        </footer>
      </div>
    </div>
  )
}

function StatCard({ label, value, sub, badge, tone = 'neutral' }) {
  const isLongValue = typeof value === 'string' && value.length >= 12

  return (
    <Card className="summary__card" pad>
      <div className="summary__top">
        <div className="summary__label">{label}</div>
        <div className={`stat-icon stat-icon--${tone}`} aria-hidden="true">
          <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
            <path d="M12 3 20 6v6c0 5-3.5 7.5-8 9-4.5-1.5-8-4-8-9V6l8-3Z" />
          </svg>
        </div>
      </div>
      <div className={`summary__value${isLongValue ? ' summary__value--long' : ''}`}>
        <span className="summary__value-text">{value}</span>
      </div>
      <div className="summary__meta">{badge || null}</div>
      {sub ? <div className="summary__sub">{sub}</div> : null}
    </Card>
  )
}

function MiniBars({ items }) {
  const total = items.reduce((s, i) => s + i.value, 0)
  if (!total) {
    return <EmptyState title="No analysis available" hint="Charts will appear when monitoring results are available." />
  }
  const max = Math.max(...items.map((i) => i.value), 1)
  return (
    <div className="bars" aria-label="Activity distribution">
      {items.map((item) => (
        <div className="bar-row" key={item.label} style={{ gridTemplateColumns: '140px 1fr 60px' }}>
          <span className="bar-label">{item.label}</span>
          <span className="bar-track">
            <span className={`bar-fill ${item.tone ? `bar-fill--${item.tone}` : ''}`} style={{ width: `${(item.value / max) * 100}%` }} />
          </span>
          <span className="bar-value">{item.value}</span>
        </div>
      ))}
      <div className="chart-legend">
        {items.map((item) => (
          <span className="legend-item" key={item.label}>
            <span className={`legend-swatch ${item.tone ? `legend-swatch--${item.tone}` : 'legend-swatch--muted'}`} />
            {item.label}: {item.value}
          </span>
        ))}
      </div>
    </div>
  )
}

export function Dashboard() {
  const status = useApiRequest(() => api.monitoring.status(), { interval: 8000 })
  const events = useApiRequest(() => api.monitoring.events(), { interval: 8000 })
  const alerts = useApiRequest(() => api.monitoring.alerts(), { interval: 8000 })
  const [selectedAlert, setSelectedAlert] = useState(null)
  const [alertDetail, setAlertDetail] = useState(null)
  const [alertDetailLoading, setAlertDetailLoading] = useState(false)
  const [alertDetailError, setAlertDetailError] = useState(null)
  const [alertDetailRetry, setAlertDetailRetry] = useState(0)
  const [busyAction, setBusyAction] = useState(null)
  const [failedAction, setFailedAction] = useState(null)
  const [actionError, setActionError] = useState(null)
  const [confirmation, setConfirmation] = useState(null)
  const [updated, setUpdated] = useState(false)
  const [pageNotice, setPageNotice] = useState(null)

  useEffect(() => {
    if (!selectedAlert?.window_id) return undefined

    let active = true
    setAlertDetail(null)
    setAlertDetailLoading(true)
    setAlertDetailError(null)
    setFailedAction(null)
    setActionError(null)
    setConfirmation(null)
    setUpdated(false)

    api.monitoring.review(selectedAlert.window_id)
      .then((response) => {
        if (active) setAlertDetail(response?.report || response)
      })
      .catch((error) => {
        if (active) setAlertDetailError(error)
      })
      .finally(() => {
        if (active) setAlertDetailLoading(false)
      })

    return () => { active = false }
  }, [selectedAlert, alertDetailRetry])

  async function handleAlertAction(action) {
    const windowId = selectedAlert?.window_id
    if (!windowId || busyAction || !DASHBOARD_REVIEW_ACTIONS.includes(action)) return

    setBusyAction(action)
    setFailedAction(null)
    setActionError(null)
    setConfirmation(null)
    try {
      const response = await api.monitoring.action(windowId, action)
      const analysis = response?.analysis
      if (action === 'VERIFY') {
        setAlertDetail({
          ...(alertDetail || {}),
          ...(analysis || response || {}),
          window_id: windowId,
        })
        setConfirmation({
          message: response?.message || 'Action recorded.',
          notice: response?.notice,
        })
        setUpdated(true)
      } else {
        setSelectedAlert(null)
        setPageNotice({
          action,
          windowId,
          message: response?.message || 'Action recorded.',
          notice: response?.notice,
        })
      }

      await Promise.all([status.retry(), events.retry(), alerts.retry()])
    } catch (error) {
      setFailedAction(action)
      setActionError(error)
    } finally {
      setBusyAction(null)
    }
  }

  const mon = status.data
  const latestEvents = Array.isArray(events.data?.events) ? events.data.events : []
  const latest = latestEvents[latestEvents.length - 1]
  const alertList = Array.isArray(alerts.data?.alerts) ? alerts.data.alerts : []
  const activeAlerts = alertList.filter((a) => a && a.active)

  const total = latestEvents.length
  const benign = latestEvents.filter((e) => String(e.detection_status || '').toUpperCase() === 'NORMAL').length
  const malicious = latestEvents.filter((e) => String(e.detection_status || '').toUpperCase() === 'KNOWN ATTACK').length
  const suspicious = latestEvents.filter((e) => {
    const s = String(e.detection_status || '').toUpperCase()
    return s === 'SUSPICIOUS' || s === 'ANOMALOUS'
  }).length

  const currentRisk =
    latest && typeof latest.refined_risk_score === 'number'
      ? { value: formatScore(latest.refined_risk_score), badge: <RiskBadge value={latest.refined_risk_score} />, sub: `Last updated ${formatTime(latest.timestamp)}`, tone: String(latest.risk_category || '').toLowerCase() || 'neutral' }
      : { value: 'No analysis available', badge: null, sub: 'No completed monitoring window yet', tone: 'neutral' }

  const decision =
    latest && latest.decision
      ? { value: formatDecisionDisplay(latest.decision), badge: <RiskBadge value={latest.risk_category}>{latest.risk_category || '—'}</RiskBadge>, sub: 'Based on the latest monitoring window', tone: String(latest.risk_category || '').toLowerCase() || 'neutral' }
      : { value: 'No analysis available', badge: null, sub: 'No completed monitoring window yet', tone: 'neutral' }

  const threatStatus =
    latest && latest.detection_status
      ? { value: latest.detection_status, badge: null, sub: 'Detection category from latest analysis', tone: detectionTone(latest.detection_status) }
      : { value: 'No analysis available', badge: null, sub: 'No analysis has been produced yet', tone: 'neutral' }

  const monStatus = mon
    ? {
        value: mon.state,
        badge: <Badge tone={mon.state === 'RUNNING' ? 'low' : mon.state === 'PAUSED' ? 'medium' : 'neutral'}>{MONITORING_STATES[mon.state]?.label || mon.state}</Badge>,
        sub: `${mon.events_count} events · ${mon.results_count} results`,
        tone: mon.state === 'RUNNING' ? 'low' : mon.state === 'PAUSED' ? 'medium' : 'neutral',
      }
    : { value: '—', badge: null, sub: 'Monitoring status unavailable', tone: 'neutral' }

  const recentAlerts = latestEvents
    .filter((e) => {
      const s = String(e.detection_status || '').toUpperCase()
      return s !== 'NORMAL'
    })
    .slice(-6, -1)
    .reverse()

  return (
    <div className="dashboard-page">
      <PageHead
        title="Security Dashboard"
        desc="Overview of the adaptive threat detection system. The summary below reflects real monitoring and analysis data from the backend."
        actions={
          <button type="button" className="btn btn--ghost" onClick={() => { status.retry(); events.retry(); alerts.retry() }}>
            Refresh
          </button>
        }
      />

      <div className="grid grid--4">
        <StatCard label="Current Risk" value={currentRisk.value} badge={currentRisk.badge} sub={currentRisk.sub} tone={currentRisk.tone} />
        <StatCard label="Security Decision" value={decision.value} badge={decision.badge} sub={decision.sub} tone={decision.tone} />
        <StatCard label="Detection Category" value={threatStatus.value} badge={threatStatus.badge} sub={threatStatus.sub} tone={threatStatus.tone} />
        <StatCard label="Monitoring Status" value={monStatus.value} badge={monStatus.badge} sub={monStatus.sub} tone={monStatus.tone} />
      </div>

      <div className="grid grid--4 section-spacer">
        <StatCard label="Analyzed Activities" value={total} sub="Total monitoring windows processed" tone="neutral" />
        <StatCard label="Benign" value={benign} sub="Normal detection results" tone="low" />
        <StatCard label="Suspicious / Anomalous" value={suspicious} sub="Needs review or unusual behaviour" tone="medium" />
        <StatCard label="Malicious" value={malicious} sub="Known attack detections" tone="high" />
      </div>

      <div className="grid grid--2 section-spacer">
        <Card title="Detection Overview" sub="Distribution from monitoring results">
          {events.loading && !events.data ? <LoadingState label="Loading dashboard data..." skeleton /> : null}
          {!events.loading && !events.data ? (
            <EmptyState title="No analysis available" hint="Charts will appear when monitoring results are available." />
          ) : null}
          {events.data ? (
            <MiniBars
              items={[
                { label: 'Benign', value: benign, tone: 'low' },
                { label: 'Suspicious / Anomalous', value: suspicious, tone: 'medium' },
                { label: 'Malicious', value: malicious, tone: 'high' },
              ]}
            />
          ) : null}
        </Card>

        <Card title="Recent Security Alerts" sub="Latest non-normal monitoring results">
          {events.loading && !events.data ? <LoadingState label="Loading alerts..." skeleton /> : null}
          {events.error && !events.data ? <ErrorState error={events.error} onRetry={events.retry} /> : null}
          {!events.loading && !events.error && recentAlerts.length === 0 ? (
            <EmptyState title="No recent alerts" hint="When suspicious or malicious activity is detected, it will appear here." />
          ) : null}
          {pageNotice ? (
            <div className="notice notice--info" role="status" style={{ marginBottom: 12 }}>
              <strong>{pageNotice.message}</strong>
              <div>Monitoring window <span className="mono">{pageNotice.windowId}</span> · {pageNotice.action}</div>
              {pageNotice.notice ? <div>{pageNotice.notice}</div> : null}
            </div>
          ) : null}
          {recentAlerts.length > 0 ? (
            <div className="table-wrap">
              <table className="table">
                <thead>
                  <tr>
                    <th>Time</th>
                    <th>Detection</th>
                    <th>Risk level</th>
                    <th>Risk score</th>
                    <th>Action</th>
                  </tr>
                </thead>
                <tbody>
                  {recentAlerts.map((e, i) => (
                    <tr key={e.window_id || i}>
                      <td className="mono">{formatTime(e.timestamp)}</td>
                      <td><Badge tone={String(e.detection_status || '').toUpperCase() === 'KNOWN ATTACK' ? 'high' : 'medium'}>{e.detection_status || '—'}</Badge></td>
                      <td><RiskBadge value={e.risk_category}>{e.risk_category || '—'}</RiskBadge></td>
                      <td className="mono">{typeof e.refined_risk_score === 'number' ? formatScore(e.refined_risk_score) : '—'}</td>
                      <td>
                        <button
                          type="button"
                          className="btn btn--sm btn--ghost"
                          disabled={!e.window_id}
                          title={e.window_id ? 'View this monitoring window report' : 'This alert has no monitoring window ID'}
                          aria-label={`View Details for window ${e.window_id || 'unavailable'}`}
                          onClick={() => {
                            setSelectedAlert(e)
                            setAlertDetailRetry((retry) => retry + 1)
                          }}
                        >
                          View Details
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : null}
          {activeAlerts.length > 0 ? (
            <div className="notice notice--warn" style={{ marginTop: 12 }}>
              <span><strong>{activeAlerts.length}</strong> active behaviour alert{activeAlerts.length === 1 ? '' : 's'} detected for previously allowed activities. Review them in Continuous Monitoring.</span>
            </div>
          ) : null}
        </Card>
      </div>

      <div className="section-spacer">
        <Card
          title="Monitoring Snapshot"
          sub="Live monitoring service status"
          actions={
            <button type="button" className="btn btn--ghost" onClick={() => { status.retry(); events.retry() }}>
              Refresh
            </button>
          }
        >
          {status.loading && !status.data ? <LoadingState label="Fetching monitoring status..." skeleton /> : null}
          {status.error && !status.data ? <ErrorState error={status.error} onRetry={status.retry} /> : null}
          {status.data ? (
            <div className="grid grid--3">
              <div className="detail-list">
                <div className="kv"><span className="kv__key">Monitoring state</span><span className="kv__value">{status.data.state}</span></div>
                <div className="kv"><span className="kv__key">Events collected</span><span className="kv__value">{status.data.events_count}</span></div>
                <div className="kv"><span className="kv__key">Analysis results</span><span className="kv__value">{status.data.results_count}</span></div>
              </div>
              <div className="detail-list">
                <div className="kv"><span className="kv__key">Recent alerts (non-normal)</span><span className="kv__value">{recentAlerts.length}</span></div>
                <div className="kv"><span className="kv__key">Active behaviour alerts</span><span className="kv__value">{activeAlerts.length}</span></div>
                <div className="kv"><span className="kv__key">Latest window</span><span className="kv__value">{latest?.window_id || '—'}</span></div>
              </div>
              <div className="notice notice--info" style={{ alignSelf: 'start' }}>
                <div>
                  <strong>What this means</strong>
                  <div style={{ marginTop: 6 }}>
                    This dashboard shows real results from the detection and monitoring pipeline. When no monitoring window has completed yet, the system reports “No analysis available” instead of showing fabricated values.
                  </div>
                </div>
              </div>
            </div>
          ) : null}
        </Card>
      </div>

      <AlertDetailModal
        record={selectedAlert}
        alertDetail={alertDetail}
        loading={alertDetailLoading}
        error={alertDetailError}
        actionError={actionError}
        confirmation={confirmation}
        busyAction={busyAction}
        updated={updated}
        onClose={() => setSelectedAlert(null)}
        onRetry={() => setAlertDetailRetry((retry) => retry + 1)}
        onRetryAction={() => handleAlertAction(failedAction)}
        onAction={handleAlertAction}
      />
    </div>
  )
}

export default Dashboard





