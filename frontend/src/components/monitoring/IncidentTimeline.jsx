import React from 'react'
import { Card } from '../common/Card'
import { Badge } from '../common/Badge'
import { RiskBadge } from '../common/RiskBadge'
import { EmptyState, ErrorState, LoadingState } from '../common/States'
import { formatScore, formatTime } from '../../utils/format'

/**
 * Read-only Incident Timeline.
 *
 * Merges the monitoring windows and the post-ALLOW behaviour-change alerts into
 * one chronological list (oldest first), exactly as returned by
 * GET /api/v1/monitoring/timeline. The panel never invents evidence: every
 * value comes from the existing monitoring service and mirrors the fields
 * already shown in the Active Monitoring and alerts tables.
 */

const STATUS_TONE = {
  NORMAL: 'low',
  SUSPICIOUS: 'medium',
  'KNOWN ATTACK': 'high',
  ANOMALOUS: 'high',
  UNKNOWN: 'info',
}

const STATE_TONE = {
  ACTIVE: 'info',
  ALLOWED: 'low',
  BLOCKED: 'high',
  VERIFIED: 'medium',
  RESOLVED: 'neutral',
}

const TYPE_TONE = { WINDOW: 'info', ALERT: 'high' }

function StatusBadge({ status }) {
  const value = status || 'UNKNOWN'
  return <Badge tone={STATUS_TONE[value] || 'info'}>{value}</Badge>
}

function stateLabel(entry) {
  const action = entry.user_action ? String(entry.user_action).toUpperCase() : null
  const status = entry.list_status ? String(entry.list_status).toUpperCase() : null
  if (action && status && action !== status) return `${action} · ${status}`
  return action || status || '—'
}

export function IncidentTimeline({ entries, count, truncated, loading, error, onRetry }) {
  const list = Array.isArray(entries) ? entries : []
  const total = typeof count === 'number' ? count : list.length

  return (
    <Card
      title="Incident Timeline"
      sub={`${total} ${total === 1 ? 'entry' : 'entries'}${truncated ? ' · most recent shown' : ''}`}
    >
      {loading && list.length === 0 ? <LoadingState label="Loading incident timeline..." skeleton /> : null}
      {error && list.length === 0 ? <ErrorState error={error} onRetry={onRetry} /> : null}
      {!loading && !error && list.length === 0 ? (
        <EmptyState
          title="No timeline entries"
          hint="Monitoring windows and behaviour-change alerts appear here in chronological order as the pipeline produces them."
        />
      ) : null}
      {list.length > 0 ? (
        <div>
          <div className="table-wrap">
            <table className="table" data-testid="timeline-table">
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Type</th>
                  <th>Window ID</th>
                  <th>Alert ID</th>
                  <th>Scenario / Activity</th>
                  <th>Severity</th>
                  <th>Risk Score</th>
                  <th>Detection</th>
                  <th>Action / State</th>
                </tr>
              </thead>
              <tbody>
                {list.map((entry, i) => (
                  <tr key={`${entry.entry_type}-${entry.window_id || entry.alert_id || i}-${i}`}>
                    <td className="mono">{formatTime(entry.timestamp)}</td>
                    <td>
                      <Badge tone={TYPE_TONE[entry.entry_type] || 'neutral'}>{entry.entry_type || '—'}</Badge>
                    </td>
                    <td className="mono">{entry.window_id || '—'}</td>
                    <td className="mono">{entry.alert_id || '—'}</td>
                    <td className="mono">
                      {entry.scenario || '—'}
                      {entry.activity_id ? ` · ${entry.activity_id}` : ''}
                    </td>
                    <td><RiskBadge value={entry.severity} /></td>
                    <td className="mono">
                      {typeof entry.risk_score === 'number' ? formatScore(entry.risk_score) : '—'}
                    </td>
                    <td><StatusBadge status={entry.detection_status} /></td>
                    <td>
                      <Badge tone={STATE_TONE[entry.list_status] || 'info'}>{stateLabel(entry)}</Badge>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="notice notice--info" style={{ marginTop: 12 }}>
            Chronological, read-only view of the same windows and alerts shown in the tables below.
            Showing the most recent {list.length} entr{list.length === 1 ? 'y' : 'ies'}
            {truncated ? ' (older entries are omitted).' : '.'}
          </div>
        </div>
      ) : null}
    </Card>
  )
}

export default IncidentTimeline


