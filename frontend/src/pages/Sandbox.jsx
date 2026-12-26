import React, { useState } from 'react'
import { PageHead } from '../components/common/PageHead'
import { Card } from '../components/common/Card'
import { RiskBadge } from '../components/common/RiskBadge'
import { DeviationBars } from '../components/common/DeviationBars'
import { Badge } from '../components/common/Badge'
import { EmptyState, ErrorState, LoadingState } from '../components/common/States'
import { useApiRequest } from '../hooks/useApiRequest'
import { api } from '../services/api'
import { SCENARIOS } from '../constants'
import { cn, formatScore } from '../utils/format'

const SAFE_LINK_ID = /^[A-Za-z0-9_.:-]{1,200}$/

function safeQueryId(value) {
  const text = String(value || '').trim()
  if (!text || text.includes('..') || !SAFE_LINK_ID.test(text)) return ''
  return text
}

function readInitialLinkIds() {
  if (typeof window === 'undefined') return { windowId: '', candidateId: '' }
  try {
    const params = new URLSearchParams(window.location.search || '')
    return {
      windowId: safeQueryId(params.get('window_id')),
      candidateId: safeQueryId(params.get('candidate_id')),
    }
  } catch {
    return { windowId: '', candidateId: '' }
  }
}

export function Sandbox() {
  const [scenario, setScenario] = useState('NORMAL_BEHAVIOUR')
  const [initialLink] = useState(readInitialLinkIds)

  const result = useApiRequest((scenarioId) => api.behaviour({ scenario: scenarioId, features: {} }), { lazy: true })
  // Deep-link IDs are prefilled only. Verification never runs until the user
  // clicks the existing verification button.
  const [windowId, setWindowId] = useState(initialLink.windowId)
  const [candidateId, setCandidateId] = useState(initialLink.candidateId)
  const [verifyData, setVerifyData] = useState(null)
  const [verifyError, setVerifyError] = useState(null)
  const [verifyValidation, setVerifyValidation] = useState(null)
  const [verifyLoading, setVerifyLoading] = useState(false)

  const runScenario = (id) => {
    setScenario(id)
    result.trigger(id)
  }

  const hasLinkedTarget = Boolean(windowId.trim() || candidateId.trim())

  async function runLinkedVerification() {
    const wid = windowId.trim()
    const cid = candidateId.trim()
    if (!wid && !cid) {
      setVerifyValidation('Enter a monitoring window ID or a TKB candidate ID first.')
      return
    }
    setVerifyValidation(null)
    setVerifyError(null)
    setVerifyLoading(true)
    try {
      const data = await api.verifySandbox({ window_id: wid, candidate_id: cid, scenario })
      setVerifyData(data)
    } catch (err) {
      setVerifyData(null)
      setVerifyError(err)
    } finally {
      setVerifyLoading(false)
    }
  }

  const selected = SCENARIOS.find((s) => s.id === scenario)
  const evidence = verifyData?.evidence || null

  return (
    <div>
      <PageHead
        title="Sandbox Analysis"
        desc="Run controlled behaviour simulations in a safe sandbox environment. This helps visualize how the system responds to different activity patterns."
      />

      <div className="notice notice--warn" style={{ marginBottom: 16 }}>
        <Badge tone="info" dot={false}>Safe simulation</Badge>
        <span>
          This sandbox uses only predefined, backend-controlled scenarios. It does <strong>not</strong> upload files, execute real malware,
          run shell commands, or access host paths.
        </span>
      </div>

      <div className="grid grid--2">
        <Card title="Controlled Scenarios" sub="Select and run a simulation">
          <div className="chips">
            {SCENARIOS.map((s) => (
              <button
                type="button"
                key={s.id}
                className={cn('chip', s.id === scenario && 'chip--active')}
                onClick={() => runScenario(s.id)}
                disabled={result.loading}
              >
                {s.label}
              </button>
            ))}
          </div>
          <div className="notice notice--info" style={{ marginTop: 14 }}>
            <div>
              <strong>{selected?.label}</strong>
              <div style={{ marginTop: 4 }}>{selected?.description}</div>
            </div>
          </div>
          {result.data && !result.loading ? <div style={{ marginTop: 14 }}><Badge tone="low">Simulation complete</Badge></div> : null}
          {result.loading ? <div style={{ marginTop: 14 }} className="muted">Running simulation...</div> : null}
        </Card>

        <Card title="Sandbox Result" sub="Simulation outcome">
          {result.loading && !result.data ? <LoadingState label="Running scenario in sandbox..." skeleton /> : null}
          {result.error && !result.data ? <ErrorState error={result.error} onRetry={() => runScenario(scenario)} /> : null}
          {result.data ? (
            <div>
              <div className="kv"><span className="kv__key">Scenario</span><span className="kv__value">{result.data.deviations?.scenario_id || scenario}</span></div>
              <div className="kv"><span className="kv__key">Behaviour deviation score</span><span className="kv__value">{formatScore(result.data.behaviour_deviation_score)} / 100</span></div>
              <div className="kv"><span className="kv__key">Deviation category</span><span className="kv__value"><RiskBadge value={result.data.category}>{result.data.category}</RiskBadge></span></div>
              <div className="notice notice--info" style={{ marginTop: 14 }}>
                <span>
                  This result shows how the selected scenario behaved compared with the normal baseline. Higher deviation indicates more unusual activity.
                </span>
              </div>
            </div>
          ) : (
            !result.loading && !result.error ? <EmptyState title="No analysis available" hint="Select a scenario above to run it inside the safe sandbox." /> : null
          )}
        </Card>
      </div>

      <div className="section-spacer">
        <Card title="Feature Summary" sub="Behaviour evidence returned by the sandbox simulation">
          {result.data && result.data.deviations ? (
            <DeviationBars deviations={result.data.deviations} />
          ) : (
            <EmptyState title="No feature evidence" hint="Run a scenario to populate the feature summary." />
          )}
        </Card>
      </div>

      <div className="section-spacer">
        <Card
          title="Linked Sandbox Verification"
          sub="Attach controlled simulation evidence to an existing monitoring window or TKB candidate"
        >
          <div className="notice notice--info" style={{ marginBottom: 14 }}>
            <span>
              Controlled simulation only. This does not execute malware, upload files, run commands or access the network. It is supporting evidence, not proof of an attack. Human review of TKB candidates is still required.
            </span>
          </div>
          <div className="grid grid--2" style={{ gap: 12 }}>
            <label className="field" htmlFor="sandbox-window-id">
              <span className="field__label">Monitoring window ID</span>
              <input
                id="sandbox-window-id"
                className="input"
                value={windowId}
                disabled={verifyLoading}
                placeholder="e.g. window id from Active Monitoring"
                onChange={(e) => { setWindowId(e.target.value); setVerifyValidation(null) }}
              />
            </label>
            <label className="field" htmlFor="sandbox-candidate-id">
              <span className="field__label">TKB candidate ID</span>
              <input
                id="sandbox-candidate-id"
                className="input"
                value={candidateId}
                disabled={verifyLoading}
                placeholder="e.g. window:..."
                onChange={(e) => { setCandidateId(e.target.value); setVerifyValidation(null) }}
              />
            </label>
          </div>
          <div style={{ marginTop: 12, display: 'flex', gap: 10, alignItems: 'center', flexWrap: 'wrap' }}>
            {hasLinkedTarget ? (
              <button type="button" className="btn btn--primary" disabled={verifyLoading} onClick={runLinkedVerification}>
                {verifyLoading ? 'Running verification...' : `Verify with ${selected?.label || scenario}`}
              </button>
            ) : (
              <span className="muted small">Enter a window ID or candidate ID to enable linked verification.</span>
            )}
            <span className="muted small">Scenario used: {selected?.label || scenario}</span>
          </div>
          {verifyValidation ? (
            <div className="notice notice--warn" role="alert" style={{ marginTop: 12 }}>{verifyValidation}</div>
          ) : null}
          {verifyError ? (
            <div style={{ marginTop: 12 }}>
              <ErrorState error={verifyError} onRetry={runLinkedVerification} />
            </div>
          ) : null}
          {verifyLoading ? (
            <div style={{ marginTop: 12 }}><LoadingState label="Running controlled sandbox verification..." /></div>
          ) : null}
          {evidence ? (
            <div style={{ marginTop: 14 }} data-testid="sandbox-verify-result">
              <div className="kv"><span className="kv__key">Evidence type</span><span className="kv__value"><Badge tone="info">{evidence.evidence_type}</Badge></span></div>
              <div className="kv"><span className="kv__key">Scenario</span><span className="kv__value">{evidence.scenario}</span></div>
              <div className="kv"><span className="kv__key">Linked window ID</span><span className="kv__value">{evidence.window_id || '—'}</span></div>
              <div className="kv"><span className="kv__key">Linked candidate ID</span><span className="kv__value">{evidence.candidate_id || 'Not linked to a candidate'}</span></div>
              <div className="kv"><span className="kv__key">Behaviour deviation score</span><span className="kv__value">{formatScore(evidence.behaviour_deviation_score)} / 100</span></div>
              <div className="kv"><span className="kv__key">Deviation category</span><span className="kv__value"><RiskBadge value={evidence.category}>{evidence.category}</RiskBadge></span></div>
              <div className="notice notice--warn" style={{ marginTop: 12 }}>
                <span>{evidence.disclaimer}</span>
              </div>
              {Array.isArray(evidence.top_contributors) && evidence.top_contributors.length > 0 ? (
                <>
                  <div className="report__sub-title" style={{ marginTop: 12 }}>Top behavioural contributors</div>
                  <div className="table-wrap">
                    <table className="table report__table">
                      <thead><tr><th>Feature</th><th>Contribution</th></tr></thead>
                      <tbody>
                        {evidence.top_contributors.map((row) => (
                          <tr key={row.feature}>
                            <td>{row.feature}</td>
                            <td className="mono">{formatScore(row.contribution)}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </>
              ) : null}
              {Array.isArray(evidence.feature_deviations) && evidence.feature_deviations.length > 0 ? (
                <>
                  <div className="report__sub-title" style={{ marginTop: 12 }}>Feature deviation summary</div>
                  <div className="table-wrap">
                    <table className="table report__table">
                      <thead><tr><th>Feature</th><th>Observed</th><th>Baseline mean</th><th>Difference</th><th>Deviation</th></tr></thead>
                      <tbody>
                        {evidence.feature_deviations.map((row) => (
                          <tr key={row.feature}>
                            <td>{row.feature}</td>
                            <td className="mono">{formatScore(row.current_value)}</td>
                            <td className="mono">{formatScore(row.baseline_mean)}</td>
                            <td className="mono">{formatScore(row.absolute_difference)}</td>
                            <td className="mono">{formatScore(row.normalized_deviation)}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </>
              ) : null}
            </div>
          ) : (
            !verifyLoading && !verifyError ? (
              <div style={{ marginTop: 12 }}>
                <EmptyState title="No linked verification yet" hint="Select a scenario, enter a window ID or candidate ID, and run verification." />
              </div>
            ) : null
          )}
        </Card>
      </div>
    </div>
  )
}

export default Sandbox

