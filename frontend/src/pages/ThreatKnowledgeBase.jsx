import React from 'react'
import { PageHead } from '../components/common/PageHead'
import { Card } from '../components/common/Card'
import { RiskBadge } from '../components/common/RiskBadge'
import { Badge } from '../components/common/Badge'
import { EmptyState, ErrorState, LoadingState } from '../components/common/States'
import { useApiRequest } from '../hooks/useApiRequest'
import { api } from '../services/api'
import { CANDIDATE_LIFECYCLE } from '../constants'
import { formatTime } from '../utils/format'

export function ThreatKnowledgeBase() {
  const threats = useApiRequest(() => api.threats(), { interval: 10000 })

  const candidates = Array.isArray(threats.data?.candidates) ? threats.data.candidates : []
  const verified = Array.isArray(threats.data?.verified) ? threats.data.verified : []

  return (
    <div>
      <PageHead
        title="Threat Knowledge Base"
        desc="Phase 10 candidate lifecycle and verified-threat registry exposed by GET /api/v1/threats."
      />

      <Card title="Candidate Lifecycle" sub="Phase 10 reference — anomaly is not yet a verified threat">
        <div className="lifecycle">
          {CANDIDATE_LIFECYCLE.map((step) => (
            <div className="lifecycle__step" key={step.state}>
              <span className="lifecycle__badge">{step.state}</span>
              <span className="lifecycle__note">{step.note}</span>
            </div>
          ))}
        </div>
        <div className="notice notice--info" style={{ marginTop: 12 }}>
          Only candidates that pass Phase 10 verification enter the verified set. A candidate logged by anomaly
          detection remains <strong>unverified</strong> until the knowledge base confirms it.
        </div>
      </Card>

      <div style={{ marginTop: 14 }}>
        <div className="grid grid--2">
          <Card title="Threat Candidates" sub={`GET /api/v1/threats → candidates (${candidates.length})`}>
            {threats.loading && !threats.data ? <LoadingState label="Loading candidates…" skeleton /> : null}
            {threats.error && !threats.data ? <ErrorState error={threats.error} onRetry={threats.retry} /> : null}
            {!threats.loading && !threats.error && candidates.length === 0 ? (
              <EmptyState title="No threat candidates" hint="Candidates enter this list when the Phase 10 pipeline reports them through the API." />
            ) : null}
            {candidates.length > 0 ? (
              <div className="table-wrap">
                <table className="table">
                  <thead>
                    <tr>
                      <th>Candidate ID</th>
                      <th>State</th>
                      <th>Source</th>
                      <th>Created</th>
                    </tr>
                  </thead>
                  <tbody>
                    {candidates.map((c, i) => (
                      <tr key={c.candidate_id || i}>
                        <td className="mono">{c.candidate_id || '—'}</td>
                        <td><RiskBadge value={c.status}>{c.status || '—'}</RiskBadge></td>
                        <td>{c.source || '—'}</td>
                        <td className="mono">{formatTime(c.created_at || c.timestamp)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : null}
          </Card>

          <Card title="Verified Threats" sub={`GET /api/v1/threats → verified (${verified.length})`}>
            {threats.loading && !threats.data ? <LoadingState label="Loading verified threats…" skeleton /> : null}
            {!threats.loading && verified.length === 0 ? (
              <EmptyState title="No verified threats" hint="Only Phase 10-verified threats are listed here." />
            ) : null}
            {verified.length > 0 ? (
              <div className="table-wrap">
                <table className="table">
                  <thead>
                    <tr>
                      <th>Threat ID</th>
                      <th>Name</th>
                      <th>Pattern</th>
                      <th>Added</th>
                    </tr>
                  </thead>
                  <tbody>
                    {verified.map((t, i) => (
                      <tr key={t.threat_id || t.signature || i}>
                        <td className="mono">{t.threat_id || '—'}</td>
                        <td>{t.name || '—'}</td>
                        <td className="mono">{t.pattern || t.signature || '—'}</td>
                        <td className="mono">{formatTime(t.created_at || t.added_at)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : null}
          </Card>
        </div>
      </div>

      <div style={{ marginTop: 14 }}>
        <div className="notice notice--info">
          <Badge tone="info" dot={false}>VERIFIED ≠ MODEL UPDATED</Badge>
          <span>
            The Phase 11 REST API exposes the knowledge base read-only. VERIFY / REJECT / MARK-BENIGN actions and
            the model/dataset update queue are Phase 10 modules that are not wired into the Phase 11 HTTP surface, so
            this dashboard never auto-verifies candidates and never implies retraining happened. Adding those
            write endpoints is recommended as a Phase 13 backend task.
          </span>
        </div>
      </div>
    </div>
  )
}

export default ThreatKnowledgeBase