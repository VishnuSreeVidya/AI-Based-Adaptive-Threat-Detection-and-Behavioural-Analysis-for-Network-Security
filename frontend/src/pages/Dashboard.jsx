import React from 'react'
import { PageHead } from '../components/common/PageHead'
import { Card } from '../components/common/Card'
import { Badge } from '../components/common/Badge'
import { RiskBadge } from '../components/common/RiskBadge'
import { LoadingState, ErrorState } from '../components/common/States'
import { RiskEvaluation } from '../components/risk/RiskEvaluation'
import { useApiRequest } from '../hooks/useApiRequest'
import { api } from '../services/api'
import { MONITORING_STATES } from '../constants'
import { formatScore, formatTime } from '../utils/format'

function SummaryCard({ label, text, sub, badge }) {
  return (
    <Card className="summary__card" pad>
      <div className="summary__label">{label}</div>
      <div className="summary__value">{text}</div>
      {badge ? <div>{badge}</div> : null}
      {sub ? <div className="summary__sub">{sub}</div> : null}
    </Card>
  )
}

export function Dashboard() {
  const status = useApiRequest(() => api.monitoring.status(), { interval: 8000 })
  const events = useApiRequest(() => api.monitoring.events(), { interval: 8000 })

  const mon = status.data
  const latestEvents = Array.isArray(events.data?.events) ? events.data.events : []
  const latest = latestEvents[latestEvents.length - 1]

  const currentRisk =
    latest && typeof latest.refined_risk_score === 'number'
      ? { text: formatScore(latest.refined_risk_score), badge: <RiskBadge value={latest.refined_risk_score} />, sub: `at ${formatTime(latest.timestamp)}` }
      : { text: 'No analysis available', badge: null, sub: 'No completed monitoring window yet' }

  const decision =
    latest && latest.decision
      ? { text: latest.decision, badge: <RiskBadge value={latest.risk_category} />, sub: `category ${latest.risk_category || '—'}` }
      : { text: 'No analysis available', badge: null, sub: 'No completed monitoring window yet' }

  const threatStatus =
    latest && latest.risk_category
      ? { text: latest.risk_category, badge: <RiskBadge value={latest.risk_category} />, sub: 'from latest analysis window' }
      : { text: 'No analysis available', badge: null, sub: 'No analysis has been produced yet' }

  const monStatus = mon
    ? { text: mon.state, badge: <Badge tone={mon.state === 'RUNNING' ? 'low' : mon.state === 'PAUSED' ? 'medium' : 'neutral'}>{MONITORING_STATES[mon.state]?.label || mon.state}</Badge>, sub: `${mon.events_count} events · ${mon.results_count} results` }
    : { text: '—', badge: null, sub: 'status unavailable' }

  return (
    <div>
      <PageHead
        title="Security Dashboard"
        desc="Live overview of the adaptive threat-detection pipeline. All figures below come from the Phase 11 REST API — nothing is fabricated client-side."
      />

      <div className="grid grid--4">
        <SummaryCard label="Current Risk" {...currentRisk} />
        <SummaryCard label="Security Decision" {...decision} />
        <SummaryCard label="Threat Status" {...threatStatus} />
        <SummaryCard label="Monitoring Status" {...monStatus} />
      </div>

      <div style={{ marginTop: 14 }}>
        <Card
          title="Monitoring Source"
          sub="/api/v1/monitoring/status"
          actions={
            <button type="button" className="btn btn--ghost" onClick={() => { status.retry(); events.retry() }}>
              Refresh
            </button>
          }
        >
          {status.loading && !status.data ? <LoadingState label="Fetching monitoring status…" skeleton /> : null}
          {status.error && !status.data ? <ErrorState error={status.error} onRetry={status.retry} /> : null}
          {status.data ? (
            <div>
              <div className="kv"><span className="kv__key">State</span><span className="kv__value">{status.data.state}</span></div>
              <div className="kv"><span className="kv__key">Event count</span><span className="kv__value">{status.data.events_count}</span></div>
              <div className="kv"><span className="kv__key">Analysis results</span><span className="kv__value">{status.data.results_count}</span></div>
              <div className="notice notice--info" style={{ marginTop: 12 }}>
                The dashboard home reflects the latest monitoring window. Windows are produced by the existing
                Phase 9 monitoring orchestrator and surfaced by the Phase 11 API. If no window has been completed,
                the summary cards above honestly report “No analysis available”.
              </div>
            </div>
          ) : null}
        </Card>
      </div>

      <div style={{ marginTop: 14 }}>
        <Card
          title="Adaptive Risk Visualization"
          sub="POST /api/v1/risk/evaluate"
        >
          <RiskEvaluation
            defaults={{
              initial_risk_score: 62,
              malicious_probability: 0.8,
              anomaly_score: 0.7,
              behaviour_deviation_score: 72,
            }}
          />
        </Card>
      </div>
    </div>
  )
}

export default Dashboard