import React, { useCallback, useState } from 'react'
import { api } from '../../services/api'
import { useApiRequest } from '../../hooks/useApiRequest'
import { RiskGauge } from '../common/RiskGauge'
import { RiskFlow } from '../common/RiskFlow'
import { ErrorState } from '../common/States'
import { formatScore } from '../../utils/format'

/**
 * Adaptive risk evaluation workspace. Posts Phase 8 inputs to the existing
 * /risk/evaluate endpoint and renders the real result (gauge + decision trace).
 * No risk formula lives in the frontend.
 */
export function RiskEvaluation({ defaults = {} }) {
  const [form, setForm] = useState({
    initial_risk_score: defaults.initial_risk_score ?? 45,
    malicious_probability: defaults.malicious_probability ?? 0.4,
    anomaly_score: defaults.anomaly_score ?? 0.4,
    behaviour_deviation_score: defaults.behaviour_deviation_score ?? 30,
  })

  const evaluate = useCallback(() => api.risk({ ...form }), [form])
  const result = useApiRequest(evaluate, { lazy: true })

  const set = (key) => (e) => {
    setForm((f) => ({ ...f, [key]: Number(e.target.value) }))
  }

  return (
    <div className="grid grid--2 risk-evaluation">
      <div className="risk-evaluation__form">
        <div className="field">
          <label className="field__label" htmlFor="risk-initial">Initial Risk Score (0–100)</label>
          <input id="risk-initial" className="input" type="number" step="1" min="0" max="100"
            value={form.initial_risk_score} onChange={set('initial_risk_score')} />
        </div>
        <div className="field">
          <label className="field__label" htmlFor="risk-malicious">Malicious Probability (0–1)</label>
          <input id="risk-malicious" className="input" type="number" step="0.05" min="0" max="1"
            value={form.malicious_probability} onChange={set('malicious_probability')} />
        </div>
        <div className="field">
          <label className="field__label" htmlFor="risk-anomaly">Anomaly Score (0–1)</label>
          <input id="risk-anomaly" className="input" type="number" step="0.05" min="0" max="1"
            value={form.anomaly_score} onChange={set('anomaly_score')} />
        </div>
        <div className="field">
          <label className="field__label" htmlFor="risk-dev">Behaviour Deviation Score (0–100)</label>
          <input id="risk-dev" className="input" type="number" step="1" min="0" max="100"
            value={form.behaviour_deviation_score} onChange={set('behaviour_deviation_score')} />
        </div>
        <button type="button" className="btn btn--primary" disabled={result.loading} onClick={() => result.trigger()}>
          {result.loading ? 'Evaluating…' : 'Evaluate Adaptive Risk'}
        </button>

        {result.error ? (
          <div style={{ marginTop: 12 }}>
            <ErrorState error={result.error} onRetry={() => result.trigger()} />
          </div>
        ) : null}
      </div>

      <div className="risk-evaluation__result">
        {result.data ? (
          <div className="risk-evaluation__output">
            <RiskGauge value={result.data.refined_risk_score} />
            <RiskFlow model={result.data} />
          </div>
        ) : (
          <div className="center-state">
            <div className="center-state__title">No analysis available</div>
            <div className="center-state__hint">
              Run an evaluation to see the Phase 8 adaptive risk result. Values come from the backend.
            </div>
          </div>
        )}
      </div>
    </div>
  )
}

export default RiskEvaluation

