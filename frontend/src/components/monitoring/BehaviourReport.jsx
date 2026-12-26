import React from 'react'
import { RiskBadge } from '../common/RiskBadge'
import { Badge } from '../common/Badge'
import { ErrorState, LoadingState } from '../common/States'
import { FEATURE_LABELS } from '../../constants'
import { formatScore, humanizeKey } from '../../utils/format'

/**
 * Behaviour Analysis Report (SOC-style drawer).
 *
 * Rendered from the backend report only — every value shown here comes from
 * GET /api/v1/monitoring/review/{window_id} or from the response of a user
 * action. Nothing is invented in the UI.
 *
 * User actions come from `report.allowed_actions`:
 *   LOW    -> [ CLOSE ]          (no security action required)
 *   MEDIUM -> [ ALLOW | VERIFY | BLOCK ]
 *   HIGH   -> [ BLOCK ]
 */

const ACTION_CLASS = {
  CLOSE: 'btn',
  ALLOW: 'btn btn--primary',
  VERIFY: 'btn',
  BLOCK: 'btn btn--danger',
}

// Automatic STATUS badge tones (pipeline-derived, never user-selected).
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

const TRACE_LABELS = {
  initial_risk_score: 'Initial risk score',
  behaviour_deviation_score: 'Behaviour deviation',
  behavioural_adjustment: 'Behavioural adjustment',
  refined_risk_score: 'Refined risk score',
  risk_category: 'Risk category',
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

function labelFor(key) {
  return FEATURE_LABELS[key] || humanizeKey(key)
}

const AVAILABILITY_COUNTS = [
  ['Modelled features', 'total'],
  ['Derived from telemetry', 'derived_count'],
  ['Controlled defaults', 'controlled_default_count'],
  ['Imputed (missing) features', 'missing_count'],
]

const AVAILABILITY_LISTS = [
  ['Controlled-default features', 'controlled_default_features'],
  ['Imputed features', 'imputed_features'],
  ['Not directly observable', 'not_directly_observable'],
]

function availabilityHasContent(availability) {
  if (!availability || typeof availability !== 'object') return false
  const hasCount = AVAILABILITY_COUNTS.some(
    ([, key]) => typeof availability[key] === 'number' && Number.isFinite(availability[key])
  )
  const hasList = AVAILABILITY_LISTS.some(
    ([, key]) => Array.isArray(availability[key]) && availability[key].length > 0
  )
  return hasCount || hasList
}

/**
 * Input-accounting panel: how the 41-feature model vector was assembled from
 * the window (derived, controlled defaults, imputed). Rendered only from the
 * backend's `feature_availability`; nothing is inferred in the UI.
 */
function FeatureAvailability({ availability }) {
  if (!availabilityHasContent(availability)) return null
  const rows = AVAILABILITY_COUNTS.filter(
    ([, key]) => typeof availability[key] === 'number' && Number.isFinite(availability[key])
  )
  const lists = AVAILABILITY_LISTS.filter(
    ([, key]) => Array.isArray(availability[key]) && availability[key].length > 0
  )
  return (
    <>
      <div className="report__panel">
        {rows.map(([label, key]) => kv(label, availability[key]))}
      </div>
      {lists.map(([title, key]) => (
        <React.Fragment key={title}>
          <div className="report__sub-title">{title}</div>
          <div className="report__hint">
            {availability[key].map(labelFor).join(', ')}
          </div>
        </React.Fragment>
      ))}
    </>
  )
}

export function BehaviourReport({
  open,
  report,
  loading,
  error,
  busyAction,
  verificationInProgress,
  updated,
  verificationCount,
  confirmation,
  onClose,
  onAction,
  onRetry,
}) {
  if (!open) return null

  const actions = report && Array.isArray(report.allowed_actions) ? report.allowed_actions : []
  const trace = (report && report.decision_trace) || {}
  const showSystemDecision = report && report.risk_level !== 'LOW'
  const baseline = (report && report.baseline_comparison) || []
  const features = (report && report.behavioural_features) || {}
  const indicators = (report && report.suspicious_indicators) || []
  const reasons = (report && report.reasons) || []
  const anomalyExplanation = (report && report.anomaly_explanation) || null
  const anomalyContributors = anomalyExplanation && Array.isArray(anomalyExplanation.top_contributors)
    ? anomalyExplanation.top_contributors
    : []
  const sandboxVerification = (report && report.sandbox_verification) || null
  const sandboxContributors = sandboxVerification && Array.isArray(sandboxVerification.top_contributors)
    ? sandboxVerification.top_contributors
    : []
  const sandboxDeviations = sandboxVerification && Array.isArray(sandboxVerification.feature_deviations)
    ? sandboxVerification.feature_deviations
    : []
  const availability = (report && report.feature_availability) || null
  const verification = report && report.verification
  // A BLOCK is recorded in place, so an already-blocked window must not offer
  // the BLOCK action a second time.
  const alreadyBlocked = Boolean(
    report && (report.list_status === 'BLOCKED' || report.user_action === 'BLOCK')
  )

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
        aria-label="Behaviour Analysis Report"
        data-testid="behaviour-report"
      >
        <header className="modal__head">
          <div className="modal__head-text">
            <div className="modal__title">Behaviour Analysis Report</div>
            <div className="modal__sub mono">
              {report ? `window ${report.window_id}` : 'loading…'}
              {updated ? ' · updated by verification' : ''}
            </div>
          </div>
          <button type="button" className="btn btn--ghost modal__close" title="Close report" onClick={onClose}>×</button>
        </header>

        <div className="modal__body">
          {loading ? <LoadingState label="Loading behaviour report..." /> : null}

          {!loading && error && !report ? <ErrorState error={error} onRetry={onRetry} /> : null}

          {!loading && error && report ? (
            <div className="notice notice--warn" role="alert">
              {error.message || 'Request failed'}
            </div>
          ) : null}

          {verificationInProgress ? (
            <div className="notice notice--info" role="status">
              <span className="spinner" aria-hidden="true" />
              <span>Re-analysing behaviour evidence against the normal baseline…</span>
            </div>
          ) : null}

          {report ? (
            <>
              <Section title="Risk Summary">
                <div className="report__stats">
                  <div className="report__stat">
                    <div className="report__stat-label">Detection Status</div>
                    <div className="report__stat-value">
                      <StatusBadge status={report.detection_status} />
                    </div>
                  </div>
                  <div className="report__stat">
                    <div className="report__stat-label">Risk Level</div>
                    <div className="report__stat-value">
                      <RiskBadge value={report.risk_level}>{report.risk_level}</RiskBadge>
                    </div>
                  </div>
                  <div className="report__stat">
                    <div className="report__stat-label">Risk Score</div>
                    <div className="report__stat-value mono">{formatScore(report.risk_score)}</div>
                  </div>
                  <div className="report__stat">
                    <div className="report__stat-label">Malicious Probability</div>
                    <div className="report__stat-value mono">{num(report.malicious_probability)}</div>
                  </div>
                  <div className="report__stat">
                    <div className="report__stat-label">Anomaly Score</div>
                    <div className="report__stat-value mono">{num(report.anomaly_score)}</div>
                  </div>
                </div>
              </Section>

              <Section title="Behaviour Analysis">
                <div className="report__panel">
                  {kv('Behaviour deviation', `${formatScore(report.behaviour_deviation)} / 100`)}
                  {kv('Behaviour category', report.behaviour_category || '—')}
                  {kv('Behavioural adjustment', formatScore(report.behavioural_adjustment))}
                  {kv('Classification', report.classification || '—')}
                </div>

                <div className="report__sub-title">Behavioural feature values vs normal baseline</div>
                {baseline.length > 0 ? (
                  <div className="table-wrap">
                    <table className="table report__table">
                      <thead>
                        <tr>
                          <th>Feature</th>
                          <th>Observed</th>
                          <th>Baseline mean</th>
                          <th>Difference</th>
                          <th>Deviation</th>
                        </tr>
                      </thead>
                      <tbody>
                        {baseline.map((row) => (
                          <tr key={row.feature}>
                            <td>{FEATURE_LABELS[row.feature] || humanizeKey(row.feature)}</td>
                            <td className="mono">{num(row.current_value, 2)}</td>
                            <td className="mono">{num(row.baseline_mean, 2)}</td>
                            <td className="mono">{num(row.absolute_difference, 2)}</td>
                            <td className="mono">{num(row.normalized_deviation, 2)}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                ) : (
                  <div className="report__hint">No per-feature baseline comparison was recorded for this window.</div>
                )}

                {Object.keys(features).length > 0 ? (
                  <>
                    <div className="report__sub-title">Behavioural features</div>
                    <div className="report__panel">
                      {Object.entries(features).map(([key, value]) =>
                        kv(FEATURE_LABELS[key] || humanizeKey(key), formatScore(value))
                      )}
                    </div>
                  </>
                ) : null}
              </Section>

              {anomalyContributors.length > 0 ? (
                <Section title="GCAE Anomaly Explanation">
                  <div className="report__hint" style={{ marginBottom: 8 }}>
                    Per-feature squared reconstruction error in model-scaled feature space. Contribution share = feature squared error / total squared error.
                  </div>
                  <div className="table-wrap">
                    <table className="table report__table">
                      <thead>
                        <tr>
                          <th>Feature (model-scaled)</th>
                          <th>Input</th>
                          <th>Reconstructed</th>
                          <th>Squared error</th>
                          <th>Share</th>
                        </tr>
                      </thead>
                      <tbody>
                        {anomalyContributors.map((row) => (
                          <tr key={row.feature}>
                            <td className="mono">{row.feature}</td>
                            <td className="mono">{num(row.input_value, 4)}</td>
                            <td className="mono">{num(row.reconstructed_value, 4)}</td>
                            <td className="mono">{num(row.squared_error, 4)}</td>
                            <td className="mono">{num(Number(row.contribution) * 100, 2)}%</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                  <div className="report__hint" style={{ marginTop: 8 }}>
                    {anomalyExplanation.disclaimer || 'Anomaly is not proof of attack; feature contributions explain reconstruction error only.'}
                  </div>
                </Section>
              ) : null}

              {sandboxVerification && sandboxVerification.evidence_type ? (
                <Section title="Linked Sandbox Verification">
                  <div className="report__hint" style={{ marginBottom: 8 }}>
                    Controlled sandbox simulation evidence attached to this window. This is supporting evidence, not proof of an attack.
                  </div>
                  <div className="report__panel">
                    {kv('Evidence type', sandboxVerification.evidence_type)}
                    {kv('Scenario', sandboxVerification.scenario || '—')}
                    {kv('Behaviour deviation', `${formatScore(sandboxVerification.behaviour_deviation_score)} / 100`)}
                    {kv('Category', sandboxVerification.category || '—')}
                  </div>
                  {sandboxContributors.length > 0 ? (
                    <>
                      <div className="report__sub-title">Top behavioural contributors</div>
                      <div className="table-wrap">
                        <table className="table report__table">
                          <thead><tr><th>Feature</th><th>Contribution</th></tr></thead>
                          <tbody>
                            {sandboxContributors.map((row) => (
                              <tr key={row.feature}>
                                <td>{row.feature}</td>
                                <td className="mono">{num(row.contribution, 3)}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    </>
                  ) : null}
                  {sandboxDeviations.length > 0 ? (
                    <>
                      <div className="report__sub-title">Feature deviation summary</div>
                      <div className="table-wrap">
                        <table className="table report__table">
                          <thead><tr><th>Feature</th><th>Observed</th><th>Baseline</th><th>Difference</th><th>Deviation</th></tr></thead>
                          <tbody>
                            {sandboxDeviations.map((row) => (
                              <tr key={row.feature}>
                                <td>{row.feature}</td>
                                <td className="mono">{num(row.current_value, 2)}</td>
                                <td className="mono">{num(row.baseline_mean, 2)}</td>
                                <td className="mono">{num(row.absolute_difference, 2)}</td>
                                <td className="mono">{num(row.normalized_deviation, 2)}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    </>
                  ) : null}
                  <div className="report__hint" style={{ marginTop: 8 }}>
                    {sandboxVerification.disclaimer}
                  </div>
                </Section>
              ) : null}

              {availabilityHasContent(availability) ? (
                <Section title="Feature Availability">
                  <FeatureAvailability availability={availability} />
                </Section>
              ) : null}

              <Section title="Suspicious Indicators">
                {reasons.length > 0 ? (
                  <ul className="report__list">
                    {reasons.map((r) => (
                      <li key={r}>{r}</li>
                    ))}
                  </ul>
                ) : (
                  <div className="report__hint">No suspicious indicator was reported for this window.</div>
                )}
                {indicators.length > 0 ? (
                  <div className="report__panel" style={{ marginTop: 8 }}>
                    {indicators.map((i) =>
                      kv(
                        FEATURE_LABELS[i.feature] || humanizeKey(i.feature || ''),
                        `contribution ${num(i.contribution, 2)}`
                      )
                    )}
                  </div>
                ) : null}
              </Section>

              <Section title="Decision Explanation">
                <p className="report__prose">
                  The pipeline classified this window as <strong>{report.risk_level}</strong> risk
                  (refined score {formatScore(report.risk_score)}) from an initial score of{' '}
                  {formatScore(report.initial_risk_score)} adjusted by a behavioural deviation of{' '}
                  {formatScore(report.behaviour_deviation)} against the normal baseline.
                </p>
                <div className="report__panel">
                  {Object.entries(trace)
                    .filter(([key]) => key !== 'decision' && key !== 'reasons')
                    .map(([key, value]) =>
                      kv(TRACE_LABELS[key] || humanizeKey(key), typeof value === 'number' ? formatScore(value) : String(value))
                    )}
                  {showSystemDecision && trace.decision
                    ? kv('System pipeline decision', String(trace.decision))
                    : null}
                </div>
              </Section>

              <Section title="Recommended Action">
                <div className="report__recommendation">
                  <RiskBadge value={report.risk_level}>{report.recommendation}</RiskBadge>
                </div>
                <p className="report__prose">{report.recommendation_detail}</p>
              </Section>

              <Section title="User Actions">
                {verification ? (
                  <div className="report__panel">
                    {kv('Verification analyses', `${verification.count} of 1`)}
                    {kv('Original risk', verification.original_risk || '—')}
                    {kv('Verification risk', verification.verification_risk || '—')}
                    {kv('Original behaviour deviation', formatScore(verification.original_behaviour_deviation))}
                    {kv('Verified behaviour deviation', formatScore(verification.verified_behaviour_deviation))}
                  </div>
                ) : null}

                <div className="report__panel">
                  {kv(
                    'User action',
                    report.user_action || (report.risk_level === 'LOW' ? 'not required' : 'none yet')
                  )}
                  {report.risk_level !== 'LOW' ? kv('Status', report.status || 'pending') : null}
                </div>

                {confirmation ? (
                  <div className="notice notice--info" role="status">
                    <span>{confirmation.message}</span>
                  </div>
                ) : null}
                {confirmation && confirmation.notice ? (
                  <div className="report__hint">{confirmation.notice}</div>
                ) : null}
              </Section>
            </>
          ) : null}
        </div>

        {report && !loading ? (
          <footer className="modal__foot">
            <div className="modal__foot-actions">
              {report.window_id ? (
                <a
                  className="btn"
                  href={`/sandbox?window_id=${encodeURIComponent(report.window_id)}`}
                  title="Open the sandbox with this monitoring window prefilled; verification still requires a click"
                >
                  Verify in Sandbox
                </a>
              ) : null}
              {actions.map((action) => {
                const verifyUsed = action === 'VERIFY' && Number(verificationCount) >= 1
                const blockUsed = action === 'BLOCK' && alreadyBlocked
                const title = verifyUsed
                  ? 'Verification already completed for this window'
                  : blockUsed
                    ? 'This window is already blocked'
                    : undefined
                return (
                  <button
                    key={action}
                    type="button"
                    className={ACTION_CLASS[action] || 'btn'}
                    title={title}
                    disabled={Boolean(busyAction) || verificationInProgress || verifyUsed || blockUsed}
                    onClick={() => onAction(action)}
                  >
                    {action}
                  </button>
                )
              })}
            </div>
          </footer>
        ) : null}
      </div>
    </div>
  )
}

export default BehaviourReport


