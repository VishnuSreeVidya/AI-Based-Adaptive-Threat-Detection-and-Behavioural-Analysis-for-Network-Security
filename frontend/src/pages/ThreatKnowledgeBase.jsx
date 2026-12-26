import React, { useState } from 'react'
import { PageHead } from '../components/common/PageHead'
import { Card } from '../components/common/Card'
import { RiskBadge } from '../components/common/RiskBadge'
import { Badge } from '../components/common/Badge'
import { EmptyState, ErrorState, LoadingState } from '../components/common/States'
import { useApiRequest } from '../hooks/useApiRequest'
import { api } from '../services/api'
import { CANDIDATE_LIFECYCLE } from '../constants'
import { formatTime } from '../utils/format'

const REVIEW_ACTIONS = [
  { value: 'UNDER_REVIEW', label: 'Mark under review', confirm: false },
  { value: 'VERIFIED_THREAT', label: 'Verify threat', confirm: true },
  { value: 'REJECTED', label: 'Reject', confirm: true },
  { value: 'BENIGN', label: 'Mark benign', confirm: true },
]

const FINAL_STATUSES = new Set(['VERIFIED_THREAT', 'REJECTED', 'BENIGN'])

function actionLabel(value) {
  return REVIEW_ACTIONS.find((a) => a.value === value)?.label || value
}

function needsConfirmation(action) {
  return REVIEW_ACTIONS.find((a) => a.value === action)?.confirm === true
}

export function ThreatKnowledgeBase() {
  const threats = useApiRequest(() => api.threats(), { interval: 10000 })
  const learning = useApiRequest(() => api.learning(), { interval: 10000 })
  const [drafts, setDrafts] = useState({})
  const [pendingId, setPendingId] = useState(null)
  const [notice, setNotice] = useState(null)
  const [confirming, setConfirming] = useState(null) // { candidateId, action, reason }
  const [expandedEvidence, setExpandedEvidence] = useState(null)
  const [learningDrafts, setLearningDrafts] = useState({})
  const [learningPendingId, setLearningPendingId] = useState(null)
  const [learningConfirming, setLearningConfirming] = useState(null)
  const [learningNotice, setLearningNotice] = useState(null)

  const candidates = Array.isArray(threats.data?.candidates) ? threats.data.candidates : []
  const verified = Array.isArray(threats.data?.verified) ? threats.data.verified : []
  const learningApprovals = Array.isArray(learning.data?.approvals) ? learning.data.approvals : []
  const learningLatestVersion = Number(learning.data?.latest_version || 0)
  const approvedLearningIds = new Set(learningApprovals.map((a) => String(a?.candidate_id || '')))
  const learningCandidates = candidates.filter((c) => String(c?.status || '').toUpperCase() === 'VERIFIED_THREAT')

  function getDraft(candidateId) {
    return drafts[candidateId] || { action: 'UNDER_REVIEW', reason: '' }
  }

  function updateDraft(candidateId, patch) {
    setDrafts((prev) => ({
      ...prev,
      [candidateId]: { ...getDraft(candidateId), ...patch },
    }))
  }

  function clearDraft(candidateId) {
    setDrafts((prev) => {
      const next = { ...prev }
      delete next[candidateId]
      return next
    })
  }

  async function submitReview(candidateId, action, reason) {
    const cleanReason = String(reason || '').trim()
    if (!candidateId || !cleanReason || pendingId) return
    setPendingId(candidateId)
    setNotice(null)
    try {
      const result = await api.reviewThreat(candidateId, {
        action,
        reason: cleanReason,
        actor: 'dashboard-user',
      })
      const newStatus = result?.review?.new_status || result?.candidate?.status || action
      setNotice({
        tone: 'success',
        message: `Candidate ${candidateId} updated to ${newStatus}.`,
      })
      clearDraft(candidateId)
      setConfirming(null)
      await threats.retry()
    } catch (err) {
      setNotice({
        tone: 'danger',
        message: err?.message || 'Review request failed.',
      })
    } finally {
      setPendingId(null)
    }
  }

  function handleReviewSubmit(candidate) {
    const candidateId = candidate?.candidate_id
    if (!candidateId || pendingId) return
    const draft = getDraft(candidateId)
    const reason = String(draft.reason || '').trim()
    const action = draft.action || 'UNDER_REVIEW'
    if (!reason) {
      setNotice({ tone: 'warn', message: 'A review reason is required before submitting.' })
      return
    }
    if (needsConfirmation(action)) {
      setConfirming({ candidateId, action, reason })
      return
    }
    submitReview(candidateId, action, reason)
  }

  function getLearningDraft(candidateId) {
    return learningDrafts[candidateId] || { reason: '', actor: 'dashboard-user' }
  }

  function updateLearningDraft(candidateId, patch) {
    setLearningDrafts((prev) => ({
      ...prev,
      [candidateId]: { ...getLearningDraft(candidateId), ...patch },
    }))
  }

  function clearLearningDraft(candidateId) {
    setLearningDrafts((prev) => {
      const next = { ...prev }
      delete next[candidateId]
      return next
    })
  }

  async function submitLearningApproval(candidateId, reason, actor) {
    const cleanReason = String(reason || '').trim()
    const cleanActor = String(actor || '').trim()
    if (!candidateId || !cleanReason || !cleanActor || learningPendingId) return
    setLearningPendingId(candidateId)
    setLearningNotice(null)
    try {
      const result = await api.approveThreatForLearning(candidateId, {
        reason: cleanReason,
        actor: cleanActor,
      })
      const version = result?.extension_version ?? '?'
      setLearningNotice({
        tone: 'success',
        message: `Candidate ${candidateId} approved for learning as extension v${version}. No model retraining was performed.`,
      })
      clearLearningDraft(candidateId)
      setLearningConfirming(null)
      await Promise.all([threats.retry(), learning.retry()])
    } catch (err) {
      setLearningNotice({
        tone: 'danger',
        message: err?.message || 'Learning approval request failed.',
      })
    } finally {
      setLearningPendingId(null)
    }
  }

  function handleLearningSubmit(candidate) {
    const candidateId = candidate?.candidate_id
    if (!candidateId || learningPendingId) return
    const draft = getLearningDraft(candidateId)
    const reason = String(draft.reason || '').trim()
    const actor = String(draft.actor || '').trim()
    if (!reason || !actor) {
      setLearningNotice({ tone: 'warn', message: 'A review reason and actor are required before learning approval.' })
      return
    }
    setLearningConfirming({ candidateId, reason, actor })
  }

  return (
    <div>
      <PageHead
        title="Threat Knowledge Base"
        desc="Review candidate threats detected by the system and track which ones have been verified by a human reviewer."
      />

      <Card title="Candidate Lifecycle" sub="How a detection becomes a verified threat">
        <div className="lifecycle">
          {CANDIDATE_LIFECYCLE.map((step) => (
            <div className="lifecycle__step" key={step.state}>
              <span className="lifecycle__badge">{step.state}</span>
              <span className="lifecycle__note">{step.note}</span>
            </div>
          ))}
        </div>
        <div className="notice notice--info" style={{ marginTop: 14 }}>
          <span>An anomaly or suspicious pattern is <strong>not</strong> a verified threat until a human reviewer confirms it. The system records review decisions for traceability.</span>
        </div>
      </Card>

      {notice ? (
        <div style={{ marginTop: 14 }}>
          <div className={`notice ${notice.tone === 'danger' ? 'notice--warn' : 'notice--info'}`} role={notice.tone === 'danger' ? 'alert' : 'status'}>
            {notice.message}
          </div>
        </div>
      ) : null}

      <div className="section-spacer">
        <div className="grid grid--2">
          <Card title="Threat Candidates" sub={`Candidates awaiting or under review (${candidates.length})`}>
            {threats.loading && !threats.data ? <LoadingState label="Loading candidates..." skeleton /> : null}
            {threats.error && !threats.data ? <ErrorState error={threats.error} onRetry={threats.retry} /> : null}
            {!threats.loading && !threats.error && candidates.length === 0 ? (
              <EmptyState title="No threat candidates" hint="Candidates appear here when eligible detections are recorded by the backend." />
            ) : null}
            {candidates.length > 0 ? (
              <div className="table-wrap">
                <table className="table">
                  <thead>
                    <tr>
                      <th>Candidate ID</th>
                      <th>Status</th>
                      <th>Source</th>
                      <th>Created</th>
                      <th>Sandbox Evidence</th>
                      <th>Human Review</th>
                    </tr>
                  </thead>
                  <tbody>
                    {candidates.map((c, i) => {
                      const candidateId = c.candidate_id || `candidate-${i}`
                      const draft = getDraft(candidateId)
                      const isFinal = FINAL_STATUSES.has(c.status)
                      const isPending = pendingId === candidateId
                      const reasonMissing = !String(draft.reason || '').trim()
                      const isConfirming = confirming?.candidateId === candidateId
                      const sandboxEvidence = c.evidence?.sandbox_verification || null
                      const showEvidence = expandedEvidence === candidateId && sandboxEvidence
                      return (
                        <React.Fragment key={candidateId}>
                        <tr>
                          <td className="mono">{c.candidate_id || '—'}</td>
                          <td><RiskBadge value={c.status}>{c.status || '—'}</RiskBadge></td>
                          <td>{c.source || '—'}</td>
                          <td className="mono">{formatTime(c.created_at || c.timestamp)}</td>
                          <td>
                            <div style={{ display: 'flex', gap: 6, alignItems: 'center', flexWrap: 'wrap' }}>
                              {sandboxEvidence ? (
                                <button
                                  type="button"
                                  className="btn btn--sm btn--ghost"
                                  onClick={() => setExpandedEvidence(showEvidence ? null : candidateId)}
                                >
                                  {showEvidence ? 'Hide evidence' : 'View evidence'}
                                </button>
                              ) : (
                                <span className="muted">—</span>
                              )}
                              <a
                                className="btn btn--sm btn--ghost"
                                href={`/sandbox?candidate_id=${encodeURIComponent(candidateId)}`}
                                title="Open the sandbox with this candidate prefilled; verification still requires a click"
                              >
                                Verify in Sandbox
                              </a>
                            </div>
                          </td>
                          <td style={{ minWidth: 280 }}>
                            {isFinal ? (
                              <span className="muted">Finalized ({c.status}). No review action available.</span>
                            ) : (
                              <div style={{ display: 'grid', gap: 8 }}>
                                <label className="muted" htmlFor={`review-action-${candidateId}`} style={{ fontSize: 12 }}>Action</label>
                                <select
                                  id={`review-action-${candidateId}`}
                                  className="input"
                                  value={draft.action}
                                  disabled={isPending}
                                  onChange={(e) => {
                                    updateDraft(candidateId, { action: e.target.value })
                                    setConfirming(null)
                                  }}
                                >
                                  {REVIEW_ACTIONS.map((a) => (
                                    <option key={a.value} value={a.value}>{a.label}</option>
                                  ))}
                                </select>

                                <label className="muted" htmlFor={`review-reason-${candidateId}`} style={{ fontSize: 12 }}>Reason (required)</label>
                                <textarea
                                  id={`review-reason-${candidateId}`}
                                  className="input"
                                  rows={2}
                                  value={draft.reason}
                                  disabled={isPending}
                                  placeholder="Why are you taking this review action?"
                                  onChange={(e) => updateDraft(candidateId, { reason: e.target.value })}
                                />

                                {isConfirming ? (
                                  <div className="notice notice--warn" role="status">
                                    <div>
                                      Confirm <strong>{actionLabel(confirming.action)}</strong> for <span className="mono">{candidateId}</span>? This is an explicit human review action.
                                      <div style={{ display: 'flex', gap: 8, marginTop: 10, flexWrap: 'wrap' }}>
                                        <button
                                          type="button"
                                          className="btn btn--sm"
                                          disabled={isPending}
                                          onClick={() => submitReview(confirming.candidateId, confirming.action, confirming.reason)}
                                        >
                                          {isPending ? 'Submitting...' : 'Confirm review'}
                                        </button>
                                        <button
                                          type="button"
                                          className="btn btn--sm btn--ghost"
                                          disabled={isPending}
                                          onClick={() => setConfirming(null)}
                                        >
                                          Cancel
                                        </button>
                                      </div>
                                    </div>
                                  </div>
                                ) : (
                                  <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
                                    <button
                                      type="button"
                                      className="btn btn--sm"
                                      disabled={isPending || reasonMissing}
                                      onClick={() => handleReviewSubmit(c)}
                                    >
                                      {isPending ? 'Submitting...' : 'Submit review'}
                                    </button>
                                    <span className="muted" style={{ fontSize: 12 }}>
                                      {needsConfirmation(draft.action) ? 'Confirmation required before submit.' : 'Applies immediately on submit.'}
                                    </span>
                                  </div>
                                )}
                              </div>
                            )}
                          </td>
                        </tr>
                        {showEvidence ? (
                          <tr>
                            <td colSpan={6} style={{ background: 'var(--panel-solid)' }}>
                              <div data-testid={`sandbox-evidence-${candidateId}`}>
                                <div className="report__sub-title">Linked Sandbox Verification Evidence</div>
                                <div className="kv"><span className="kv__key">Evidence type</span><span className="kv__value">{sandboxEvidence.evidence_type}</span></div>
                                <div className="kv"><span className="kv__key">Scenario</span><span className="kv__value">{sandboxEvidence.scenario}</span></div>
                                <div className="kv"><span className="kv__key">Behaviour deviation score</span><span className="kv__value">{sandboxEvidence.behaviour_deviation_score} / 100</span></div>
                                <div className="kv"><span className="kv__key">Category</span><span className="kv__value">{sandboxEvidence.category}</span></div>
                                {Array.isArray(sandboxEvidence.top_contributors) && sandboxEvidence.top_contributors.length > 0 ? (
                                  <>
                                    <div className="report__sub-title" style={{ marginTop: 8 }}>Top behavioural contributors</div>
                                    <div className="table-wrap">
                                      <table className="table report__table">
                                        <thead><tr><th>Feature</th><th>Contribution</th></tr></thead>
                                        <tbody>
                                          {sandboxEvidence.top_contributors.map((row) => (
                                            <tr key={row.feature}>
                                              <td>{row.feature}</td>
                                              <td className="mono">{row.contribution}</td>
                                            </tr>
                                          ))}
                                        </tbody>
                                      </table>
                                    </div>
                                  </>
                                ) : null}
                                {Array.isArray(sandboxEvidence.feature_deviations) && sandboxEvidence.feature_deviations.length > 0 ? (
                                  <>
                                    <div className="report__sub-title" style={{ marginTop: 8 }}>Feature deviation summary</div>
                                    <div className="table-wrap">
                                      <table className="table report__table">
                                        <thead><tr><th>Feature</th><th>Observed</th><th>Baseline</th><th>Difference</th><th>Deviation</th></tr></thead>
                                        <tbody>
                                          {sandboxEvidence.feature_deviations.map((row) => (
                                            <tr key={row.feature}>
                                              <td>{row.feature}</td>
                                              <td className="mono">{row.current_value}</td>
                                              <td className="mono">{row.baseline_mean}</td>
                                              <td className="mono">{row.absolute_difference}</td>
                                              <td className="mono">{row.normalized_deviation}</td>
                                            </tr>
                                          ))}
                                        </tbody>
                                      </table>
                                    </div>
                                  </>
                                ) : null}
                                <div className="notice notice--warn" style={{ marginTop: 10 }}>
                                  <span>{sandboxEvidence.disclaimer}</span>
                                </div>
                              </div>
                            </td>
                          </tr>
                        ) : null}
                        </React.Fragment>
                      )
                    })}
                  </tbody>
                </table>
              </div>
            ) : null}
          </Card>

          <Card title="Verified Threats" sub={`Confirmed threats (${verified.length})`}>
            {threats.loading && !threats.data ? <LoadingState label="Loading verified threats..." skeleton /> : null}
            {!threats.loading && verified.length === 0 ? (
              <EmptyState title="No verified threats" hint="Only explicitly human-verified threats are listed here." />
            ) : null}
            {verified.length > 0 ? (
              <div className="table-wrap">
                <table className="table">
                  <thead>
                    <tr>
                      <th>Threat ID</th>
                      <th>Name / Source</th>
                      <th>Status</th>
                      <th>Added</th>
                    </tr>
                  </thead>
                  <tbody>
                    {verified.map((t, i) => (
                      <tr key={t.threat_id || t.candidate_id || t.signature || i}>
                        <td className="mono">{t.threat_id || t.candidate_id || '—'}</td>
                        <td>{t.name || t.source || '—'}</td>
                        <td><RiskBadge value={t.status || 'VERIFIED_THREAT'}>{t.status || 'VERIFIED_THREAT'}</RiskBadge></td>
                        <td className="mono">{formatTime(t.created_at || t.added_at || t.timestamp)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : null}
          </Card>
        </div>
      </div>

      <div className="section-spacer">
        <Card title="Controlled Learning" sub="Human-approved verified threats become versioned extension records. No model retraining is performed.">
          <div data-testid="controlled-learning">
            {learningNotice ? (
              <div className={`notice ${learningNotice.tone === 'danger' ? 'notice--warn' : 'notice--info'}`} role={learningNotice.tone === 'danger' ? 'alert' : 'status'} style={{ marginBottom: 12 }}>
                {learningNotice.message}
              </div>
            ) : null}
            <div className="notice notice--info" style={{ marginBottom: 12 }}>
              <span>Latest extension version: <strong>{learningLatestVersion}</strong>. Retraining performed: <strong>No</strong>. Approved patterns are stored only; active models are never replaced.</span>
            </div>
            <div className="report__sub-title">Verified candidates</div>
            {learning.loading && !learning.data ? <LoadingState label="Loading learning history..." skeleton /> : null}
            {learning.error && !learning.data ? <ErrorState error={learning.error} onRetry={learning.retry} /> : null}
            {learningCandidates.length === 0 ? (
              <EmptyState title="No verified threats for learning" hint="Only candidates with TKB status VERIFIED_THREAT can be approved for learning." />
            ) : (
              <div style={{ display: 'grid', gap: 12 }}>
                {learningCandidates.map((c) => {
                  const candidateId = c.candidate_id
                  const isApproved = approvedLearningIds.has(String(candidateId))
                  const draft = getLearningDraft(candidateId)
                  const isPending = learningPendingId === candidateId
                  const isConfirming = learningConfirming?.candidateId === candidateId
                  const reasonMissing = !String(draft.reason || '').trim()
                  const actorMissing = !String(draft.actor || '').trim()
                  return (
                    <div key={candidateId} style={{ border: '1px solid var(--border)', borderRadius: 10, padding: 12 }}>
                      <div className="mono">Verified candidate: {candidateId}</div>
                      {isApproved ? (
                        <div className="muted" style={{ marginTop: 6 }}>Already approved for learning.</div>
                      ) : isConfirming ? (
                        <div className="notice notice--warn" role="status" style={{ marginTop: 10 }}>
                          <div>
                            Confirm learning approval for <span className="mono">{learningConfirming.candidateId}</span>? No model retraining will run.
                            <div style={{ display: 'flex', gap: 8, marginTop: 10, flexWrap: 'wrap' }}>
                              <button
                                type="button"
                                className="btn btn--sm"
                                disabled={isPending}
                                onClick={() => submitLearningApproval(learningConfirming.candidateId, learningConfirming.reason, learningConfirming.actor)}
                              >
                                {isPending ? 'Approving...' : 'Confirm learning approval'}
                              </button>
                              <button
                                type="button"
                                className="btn btn--sm btn--ghost"
                                disabled={isPending}
                                onClick={() => setLearningConfirming(null)}
                              >
                                Cancel
                              </button>
                            </div>
                          </div>
                        </div>
                      ) : (
                        <div style={{ display: 'grid', gap: 8, marginTop: 8, maxWidth: 520 }}>
                          <label className="muted" htmlFor={`learning-reason-${candidateId}`} style={{ fontSize: 12 }}>Learning reason (required)</label>
                          <textarea
                            id={`learning-reason-${candidateId}`}
                            className="input"
                            rows={2}
                            value={draft.reason}
                            disabled={isPending}
                            placeholder="Why is this verified threat safe to add as an approved pattern?"
                            onChange={(e) => updateLearningDraft(candidateId, { reason: e.target.value })}
                          />
                          <label className="muted" htmlFor={`learning-actor-${candidateId}`} style={{ fontSize: 12 }}>Reviewer actor (required)</label>
                          <input
                            id={`learning-actor-${candidateId}`}
                            className="input"
                            value={draft.actor}
                            disabled={isPending}
                            onChange={(e) => updateLearningDraft(candidateId, { actor: e.target.value })}
                          />
                          <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
                            <button
                              type="button"
                              className="btn btn--sm"
                              disabled={isPending || reasonMissing || actorMissing}
                              onClick={() => handleLearningSubmit(c)}
                            >
                              {isPending ? 'Approving...' : 'Approve for learning'}
                            </button>
                            <span className="muted" style={{ fontSize: 12 }}>Confirmation required. No model retraining is performed.</span>
                          </div>
                        </div>
                      )}
                    </div>
                  )
                })}
              </div>
            )}

            <div className="report__sub-title" style={{ marginTop: 18 }}>Version and provenance history</div>
            {learningApprovals.length === 0 ? (
              <EmptyState title="No approved learning records" hint="Approved patterns and their extension versions appear here." />
            ) : (
              <div className="table-wrap">
                <table className="table">
                  <thead>
                    <tr>
                      <th>Version</th>
                      <th>Candidate ID</th>
                      <th>Actor</th>
                      <th>Reason</th>
                      <th>Approved</th>
                      <th>Status</th>
                    </tr>
                  </thead>
                  <tbody>
                    {learningApprovals.map((a, i) => (
                      <tr key={`${a.candidate_id}-${a.extension_version || i}`}>
                        <td className="mono">v{a.extension_version ?? '—'}</td>
                        <td className="mono">{a.candidate_id || '—'}</td>
                        <td>{a.actor || '—'}</td>
                        <td>{a.reason || '—'}</td>
                        <td className="mono">{formatTime(a.approved_at)}</td>
                        <td><RiskBadge value={a.verification_status || 'VERIFIED_THREAT'}>{a.verification_status || 'VERIFIED_THREAT'}</RiskBadge></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </Card>
      </div>
    </div>
  )
}

export default ThreatKnowledgeBase
