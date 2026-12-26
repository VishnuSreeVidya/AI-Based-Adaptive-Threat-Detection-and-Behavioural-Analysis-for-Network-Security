import React, { useState } from 'react'
import { Card } from '../common/Card'
import { Badge } from '../common/Badge'
import { RiskBadge } from '../common/RiskBadge'
import { EmptyState, ErrorState, LoadingState } from '../common/States'
import { FEATURE_LABELS } from '../../constants'
import { formatScore, formatTime, humanizeKey } from '../../utils/format'
import { api } from '../../services/api'

/**
 * CORE IDEA 2 - Behaviour alerts for activities that were initially ALLOWED.
 *
 * Every value comes from GET /api/v1/monitoring/alerts (and /activities). The
 * panel never invents evidence and never relabels an anomaly as a confirmed
 * attack: it shows the pipeline detection status and the explicit threat
 * verdict carried by the alert.
 */

const STATUS_TONE = {
  NORMAL: 'low',
  SUSPICIOUS: 'medium',
  'KNOWN ATTACK': 'high',
  ANOMALOUS: 'high',
  UNKNOWN: 'info',
}

function StatusBadge({ status }) {
  const value = status || 'UNKNOWN'
  return <Badge tone={STATUS_TONE[value] || 'info'}>{value}</Badge>
}

const VERDICT_TONE = {
  KNOWN_ATTACK_PATTERN: 'high',
  ANOMALOUS_UNVERIFIED: 'medium',
  SUSPICIOUS_UNVERIFIED: 'medium',
  NO_THREAT_VERDICT: 'info',
}

function num(value, digits = 3) {
  const n = Number(value)
  if (!Number.isFinite(n)) return '—'
  return n.toFixed(digits)
}

function kv(key, value) {
  return (
    <div className="kv" key={key}>
      <span className="kv__key">{key}</span>
      <span className="kv__value">{value}</span>
    </div>
  )
}

function Section({ title, children }) {
  return (
    <section className="report__section">
      <div className="report__section-title">{title}</div>
      {children}
    </section>
  )
}

function SnapshotPanel({ title, snapshot }) {
  const s = snapshot || {}
  // Backend alert snapshots (activity_tracking_service._snapshot) use
  // refined_risk_score / behaviour_deviation_score; alert summaries use
  // risk_score / behaviour_deviation. Support both without inventing values.
  const pickValue = (...values) => values.find((v) => v !== null && v !== undefined)
  const riskScore = pickValue(s.risk_score, s.refined_risk_score)
  const behaviourDeviation = pickValue(s.behaviour_deviation, s.behaviour_deviation_score)
  return (
    <div className="report__panel">
      {kv(`${title} decision`, s.decision || '—')}
      {kv(`${title} risk`, `${s.risk_category || '—'} (${formatScore(riskScore)})`)}
      {kv(`${title} detection status`, s.detection_status || '—')}
      {kv(`${title} behaviour deviation`, formatScore(behaviourDeviation))}
      {kv(`${title} anomaly score`, num(s.anomaly_score))}
      {kv(`${title} malicious probability`, num(s.malicious_probability))}
    </div>
  )
}

export function AlertDetail({
  alert,
  onClose,
  onAcknowledge,
  onResolve,
  onReopen,
  onLoadHistory,
  busy,
  actionError,
  activityDetail,
  historyLoading,
  historyError,
}) {
  if (!alert) return null
  const previous = alert.previous || {}
  const current = alert.current || {}
  const change = alert.behaviour_change || {}
  const featureChanges = change.feature_changes || []
  const reassessment = (activityDetail && activityDetail.historical_reassessment) || alert.historical_reassessment || null
  const historicalFeatureChanges = Array.isArray(reassessment?.feature_changes) ? reassessment.feature_changes : []
  const riskTrend = Array.isArray(reassessment?.risk_trend) ? reassessment.risk_trend : []

  return (
    <div
      className="modal-overlay"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose()
      }}
    >
      <div
        className="modal"
        role="dialog"
        aria-modal="true"
        aria-label="Behaviour change alert"
        data-testid="alert-detail"
      >
        <header className="modal__head">
          <div className="modal__head-text">
            <div className="modal__title">Behaviour Change Alert</div>
            <div className="modal__sub mono">
              activity {alert.activity_id} · {alert.alert_id}
            </div>
          </div>
          <button type="button" className="btn btn--ghost modal__close" title="Close alert" onClick={onClose}>×</button>
        </header>

        <div className="modal__body">
          <Section title="Alert Summary">
            <div className="report__stats">
              <div className="report__stat">
                <div className="report__stat-label">Detection Status</div>
                <div className="report__stat-value">
                  <StatusBadge status={alert.detection_status} />
                </div>
              </div>
              <div className="report__stat">
                <div className="report__stat-label">Threat Verdict</div>
                <div className="report__stat-value">
                  <Badge tone={VERDICT_TONE[alert.threat_verdict] || 'info'}>
                    {alert.threat_verdict || '—'}
                  </Badge>
                </div>
              </div>
              <div className="report__stat">
                <div className="report__stat-label">Severity</div>
                <div className="report__stat-value">
                  <RiskBadge value={alert.severity}>{alert.severity || '—'}</RiskBadge>
                </div>
              </div>
              <div className="report__stat">
                <div className="report__stat-label">Observations</div>
                <div className="report__stat-value mono">{alert.observation_count}</div>
              </div>
            </div>

            <div className="report__panel">
              {kv('First seen', formatTime(alert.first_seen))}
              {kv('Latest observation', formatTime(alert.latest_observation))}
              {kv('Previous decision', `${previous.decision || '—'} (${formatScore(previous.risk_score)})`)}
              {kv('Current decision', `${current.decision || '—'} (${formatScore(current.risk_score)})`)}
              {kv('Behaviour deviation', `${formatScore(change.deviation_before)} → ${formatScore(change.deviation_after)}`)}
              {kv('Anomaly score', num(current.anomaly_score))}
              {kv('Malicious probability', num(current.malicious_probability))}
              {kv('Alert status', alert.active ? 'ACTIVE' : 'RESOLVED')}
            </div>
          </Section>

          <Section title="Original (allowed) vs Updated analysis">
            <SnapshotPanel title="Original" snapshot={alert.original_analysis} />
            <SnapshotPanel title="Updated" snapshot={alert.updated_analysis} />
          </Section>

          <Section title="Behaviour change vs activity baseline">
            {featureChanges.length > 0 ? (
              <div className="table-wrap">
                <table className="table report__table">
                  <thead>
                    <tr>
                      <th>Feature</th>
                      <th>Baseline</th>
                      <th>Current</th>
                      <th>Change</th>
                      <th>Relative</th>
                    </tr>
                  </thead>
                  <tbody>
                    {featureChanges.map((row) => (
                      <tr key={row.feature}>
                        <td>{FEATURE_LABELS[row.feature] || humanizeKey(row.feature)}</td>
                        <td className="mono">{num(row.baseline_value, 2)}</td>
                        <td className="mono">{num(row.current_value, 2)}</td>
                        <td className="mono">{num(row.absolute_change, 2)}</td>
                        <td className="mono">{num(row.relative_change, 2)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <div className="report__hint">No per-feature change was recorded for this alert.</div>
            )}
          </Section>

          <Section title="Explanation">
            <p className="report__prose">{alert.explanation}</p>
            {alert.threat_verdict === 'ANOMALOUS_UNVERIFIED' ? (
              <div className="notice notice--warn" role="status">
                Anomaly detected: this is a deviation from normal behaviour, not a confirmed attack.
              </div>
            ) : null}
            {alert.reasons && alert.reasons.length > 0 ? (
              <ul className="report__list">
                {alert.reasons.map((r) => (
                  <li key={r}>{r}</li>
                ))}
              </ul>
            ) : null}
          </Section>

          {reassessment ? (
            <Section title="Historical reassessment">
              <div
                className="notice notice--info"
                role="status"
                data-testid="historical-reassessment-disclaimer"
                style={{ marginBottom: 8 }}
              >
                <span>
                  {reassessment.disclaimer || 'Historical reassessment is contextual evidence only. It does not replace the current model risk or change ALLOW/VERIFY/BLOCK decisions.'}
                </span>
              </div>
              <div className="report__panel" data-testid="historical-reassessment-summary">
                {kv('Current refined risk', `${reassessment.current_risk_category || '—'} (${formatScore(reassessment.current_refined_risk_score)})`)}
                {kv('Historical peak risk', `${reassessment.historical_peak_risk_category || '—'} (${formatScore(reassessment.historical_peak_risk_score)})`)}
                {kv('Available observations', reassessment.observation_count ?? '—')}
                {kv('Reassessment method', reassessment.method || '—')}
                {kv('Context only', reassessment.context_only ? 'Yes' : 'No')}
              </div>
              {reassessment.insufficient_history ? (
                <div className="report__hint">Insufficient historical observations for a trend comparison.</div>
              ) : null}
              <div className="report__sub-title">Risk trend</div>
              {riskTrend.length > 0 ? (
                <div className="table-wrap">
                  <table className="table report__table" data-testid="historical-risk-trend">
                    <thead>
                      <tr>
                        <th>Time</th>
                        <th>Window</th>
                        <th>Refined risk</th>
                        <th>Risk category</th>
                        <th>Decision</th>
                        <th>Behaviour deviation</th>
                      </tr>
                    </thead>
                    <tbody>
                      {riskTrend.map((row, i) => (
                        <tr key={`${row.window_id || i}-${i}`}>
                          <td className="mono">{formatTime(row.timestamp)}</td>
                          <td className="mono">{row.window_id || '—'}</td>
                          <td className="mono">{formatScore(row.refined_risk_score)}</td>
                          <td><RiskBadge value={row.risk_category}>{row.risk_category || '—'}</RiskBadge></td>
                          <td className="mono">{row.decision || '—'}</td>
                          <td className="mono">{formatScore(row.behaviour_deviation_score)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <div className="report__hint">No historical risk trend is available yet.</div>
              )}
              <div className="report__sub-title">Relevant feature changes</div>
              {historicalFeatureChanges.length > 0 ? (
                <div className="table-wrap">
                  <table className="table report__table" data-testid="historical-feature-changes">
                    <thead>
                      <tr>
                        <th>Feature</th>
                        <th>Baseline</th>
                        <th>Current</th>
                        <th>Change</th>
                        <th>Relative</th>
                      </tr>
                    </thead>
                    <tbody>
                      {historicalFeatureChanges.map((row) => (
                        <tr key={row.feature}>
                          <td>{FEATURE_LABELS[row.feature] || humanizeKey(row.feature)}</td>
                          <td className="mono">{num(row.baseline_value, 2)}</td>
                          <td className="mono">{num(row.current_value, 2)}</td>
                          <td className="mono">{num(row.absolute_change, 2)}</td>
                          <td className="mono">{num(row.relative_change, 2)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <div className="report__hint">No relevant feature changes were recorded in the available history.</div>
              )}
            </Section>
          ) : null}

          <Section title="Alert lifecycle">
            <div className="report__panel">
              {kv('Acknowledged', alert.acknowledged ? `Yes (${alert.acknowledged_by || 'user'})` : 'No')}
              {kv('Acknowledged at', alert.acknowledged_at ? formatTime(alert.acknowledged_at) : '—')}
              {kv('Resolution', alert.active ? 'ACTIVE' : `${alert.resolved_reason || 'RESOLVED'}`)}
              {kv('Resolved at', alert.resolved_at ? formatTime(alert.resolved_at) : '—')}
            </div>
            {Array.isArray(alert.lifecycle) && alert.lifecycle.length > 0 ? (
              <ul className="report__list" style={{ marginTop: 8 }}>
                {alert.lifecycle.map((ev, i) => (
                  <li key={`${ev.event}-${i}`}>{ev.event} · {ev.actor || 'system'} · {formatTime(ev.timestamp)}{ev.note ? ` · ${ev.note}` : ''}</li>
                ))}
              </ul>
            ) : null}
            {actionError ? <div className="notice notice--warn" role="alert" style={{ marginTop: 8 }}>{actionError}</div> : null}
            <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginTop: 10 }}>
              {!alert.acknowledged ? (
                <button type="button" className="btn btn--sm" disabled={busy} onClick={() => onAcknowledge?.(alert)}>
                  {busy ? 'Working...' : 'Acknowledge alert'}
                </button>
              ) : null}
              {alert.active ? (
                <button type="button" className="btn btn--sm btn--ghost" disabled={busy} onClick={() => onResolve?.(alert)}>
                  {busy ? 'Working...' : 'Resolve alert'}
                </button>
              ) : (
                <button type="button" className="btn btn--sm btn--ghost" disabled={busy} onClick={() => onReopen?.(alert)}>
                  {busy ? 'Working...' : 'Reopen alert'}
                </button>
              )}
              <button type="button" className="btn btn--sm btn--ghost" disabled={historyLoading} onClick={() => onLoadHistory?.(alert)}>
                {historyLoading ? 'Loading history...' : 'View activity history'}
              </button>
            </div>
          </Section>

          {historyError ? <div className="notice notice--warn" role="alert">{historyError.message || 'Activity history unavailable'}</div> : null}
          {activityDetail ? (
            <Section title="Historical behavioural backtracking">
              <div className="report__hint" style={{ marginBottom: 8 }}>
                {activityDetail.backtracking?.reassessed_risk?.note || 'Historical context from this activity only.'}
              </div>
              <div className="report__panel">
                {kv('Observations', activityDetail.backtracking?.observation_count ?? 0)}
                {kv('Peak risk', `${activityDetail.backtracking?.peak_risk_category || '—'} (${formatScore(activityDetail.backtracking?.peak_risk_score)})`)}
                {kv('Reassessed historical risk', `${activityDetail.backtracking?.reassessed_risk?.category || '—'} (${formatScore(activityDetail.backtracking?.reassessed_risk?.score)})`)}
              </div>
              {Array.isArray(activityDetail.backtracking?.timeline) && activityDetail.backtracking.timeline.length > 0 ? (
                <div className="table-wrap">
                  <table className="table report__table">
                    <thead><tr><th>Time</th><th>Window</th><th>Risk</th><th>Decision</th><th>Behaviour deviation</th></tr></thead>
                    <tbody>
                      {activityDetail.backtracking.timeline.map((row, i) => (
                        <tr key={`${row.window_id || i}-${i}`}>
                          <td className="mono">{formatTime(row.timestamp)}</td>
                          <td className="mono">{row.window_id || '—'}</td>
                          <td><RiskBadge value={row.risk_category}>{row.risk_category || '—'}</RiskBadge></td>
                          <td className="mono">{row.decision || '—'}</td>
                          <td className="mono">{formatScore(row.behaviour_deviation_score)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : null}
            </Section>
          ) : null}
        </div>

        <footer className="modal__foot">
          <div className="modal__foot-actions">
            <button type="button" className="btn" onClick={onClose}>
              CLOSE
            </button>
          </div>
        </footer>
      </div>
    </div>
  )
}

export function ActivityAlerts({ alerts, activities, loading, error, onRetry }) {
  const [selected, setSelected] = useState(null)
  const [busy, setBusy] = useState(false)
  const [actionError, setActionError] = useState(null)
  const [activityDetail, setActivityDetail] = useState(null)
  const [historyLoading, setHistoryLoading] = useState(false)
  const [historyError, setHistoryError] = useState(null)
  const list = Array.isArray(alerts) ? alerts : []
  const tracked = Array.isArray(activities) ? activities : []
  const activeCount = list.filter((a) => a.active).length

  async function runLifecycle(action) {
    if (!selected?.alert_id || busy) return
    setBusy(true)
    setActionError(null)
    try {
      const updated = action === 'acknowledge'
        ? await api.monitoring.acknowledgeAlert(selected.alert_id, { actor: 'dashboard-user' })
        : action === 'resolve'
          ? await api.monitoring.resolveAlert(selected.alert_id, { actor: 'dashboard-user', reason: 'MANUALLY_RESOLVED' })
          : await api.monitoring.reopenAlert(selected.alert_id, { actor: 'dashboard-user', reason: 'REOPENED' })
      setSelected((prev) => ({ ...(prev || {}), ...(updated || {}) }))
      await onRetry?.()
    } catch (err) {
      setActionError(err?.message || 'Alert lifecycle action failed.')
    } finally {
      setBusy(false)
    }
  }

  async function loadActivityHistory() {
    if (!selected?.activity_id || historyLoading) return
    setHistoryLoading(true)
    setHistoryError(null)
    try {
      const data = await api.monitoring.activity(selected.activity_id)
      setActivityDetail(data)
    } catch (err) {
      setActivityDetail(null)
      setHistoryError(err)
    } finally {
      setHistoryLoading(false)
    }
  }

  function closeDetail() {
    setSelected(null)
    setActivityDetail(null)
    setHistoryError(null)
    setActionError(null)
  }

  return (
    <Card
      title="Behaviour alerts: allowed activities that later changed"
      sub={`${list.length} alerts · ${activeCount} active · ${tracked.length} tracked activities`}
    >
      {loading && list.length === 0 ? <LoadingState label="Loading behaviour alerts..." skeleton /> : null}
      {!loading && error && list.length === 0 ? (
        <ErrorState error={error} onRetry={onRetry} />
      ) : null}
      {!loading && !error && list.length === 0 ? (
        <EmptyState
          title="No behaviour-change alerts"
          hint="When a controlled activity is ALLOWED and a later observation of the SAME activity changes behaviour significantly, an alert appears here with its original and updated analysis."
        />
      ) : null}

      {list.length > 0 ? (
        <div className="table-wrap">
          <table className="table" data-testid="alerts-table">
            <thead>
              <tr>
                <th>Time</th>
                <th>Activity</th>
                <th>Detection</th>
                <th>Previous decision</th>
                <th>Current decision</th>
                <th>Behaviour deviation</th>
                <th>Anomaly score</th>
                <th>Malicious probability</th>
                <th>Alert status</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {list.map((a, i) => {
                const change = a.behaviour_change || {}
                return (
                  <tr key={a.alert_id || i}>
                    <td className="mono">{formatTime(a.latest_observation || a.created_at)}</td>
                    <td className="mono">{a.activity_id || '—'}</td>
                    <td><StatusBadge status={a.detection_status} /></td>
                    <td className="mono">
                      {a.previous?.decision || '—'} ({formatScore(a.previous?.risk_score)})
                    </td>
                    <td className="mono">
                      {a.current?.decision || '—'} ({formatScore(a.current?.risk_score)})
                    </td>
                    <td className="mono">
                      {formatScore(change.deviation_before)} → {formatScore(change.deviation_after)}
                    </td>
                    <td className="mono">{num(a.current?.anomaly_score)}</td>
                    <td className="mono">{num(a.current?.malicious_probability)}</td>
                    <td>
                      <Badge tone={a.active ? 'high' : 'info'}>
                        {a.active ? 'ACTIVE' : 'RESOLVED'}
                      </Badge>
                    </td>
                    <td>
                      <button
                        type="button"
                        className="table-action"
                        title="Inspect original and updated analysis"
                        onClick={() => { setSelected(a); setActivityDetail(null); setHistoryError(null); setActionError(null) }}
                      >
                        View
                      </button>
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      ) : null}

      <div className="notice notice--info" style={{ marginTop: 12 }}>
        Alerts are raised ONLY when an activity that was initially ALLOWED changes behaviour.
        An anomaly alert is evidence of deviation, not a confirmed attack. Repeated observations
        of the same continuing change are grouped into one alert.
      </div>

      <AlertDetail
        alert={selected}
        onClose={closeDetail}
        onAcknowledge={() => runLifecycle('acknowledge')}
        onResolve={() => runLifecycle('resolve')}
        onReopen={() => runLifecycle('reopen')}
        onLoadHistory={loadActivityHistory}
        busy={busy}
        actionError={actionError}
        activityDetail={activityDetail}
        historyLoading={historyLoading}
        historyError={historyError}
      />
    </Card>
  )
}

export default ActivityAlerts


