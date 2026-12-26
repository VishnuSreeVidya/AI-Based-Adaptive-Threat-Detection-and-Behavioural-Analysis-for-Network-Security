import React, { useState } from 'react'
import { PageHead } from '../components/common/PageHead'
import { Card } from '../components/common/Card'
import { RiskBadge } from '../components/common/RiskBadge'
import { DeviationBars } from '../components/common/DeviationBars'
import { EmptyState, ErrorState, LoadingState } from '../components/common/States'
import { useApiRequest } from '../hooks/useApiRequest'
import { api } from '../services/api'
import { SCENARIOS } from '../constants'
import { cn, formatScore } from '../utils/format'

export function BehaviourAnalysis() {
  const [scenario, setScenario] = useState('NORMAL_BEHAVIOUR')
  const [run, setRun] = useState(0)

  const result = useApiRequest(
    () => api.behaviour({ scenario, features: {} }),
    { lazy: !run ? true : false }
  )

  const selected = SCENARIOS.find((s) => s.id === scenario)

  return (
    <div>
      <PageHead
        title="Behaviour Analysis"
        desc="Compare observed behaviour against a normal baseline. Select a scenario to see how much behaviour deviates and which signals changed."
      />

      <div className="grid grid--2">
        <Card title="Scenario" sub="Choose a controlled behaviour scenario">
          <p style={{ marginTop: 0, color: 'var(--text-muted)', fontSize: 13, lineHeight: 1.7, marginBottom: 14 }}>
            Select a scenario to analyze. The backend runs the controlled scenario and compares the observed behaviour with the baseline.
          </p>
          <div className="chips">
            {SCENARIOS.map((s) => (
              <button
                type="button"
                key={s.id}
                className={cn('chip', s.id === scenario && 'chip--active')}
                onClick={() => { setScenario(s.id); setRun((r) => r + 1) }}
              >
                {s.label}
              </button>
            ))}
          </div>
          <div className="notice notice--info" style={{ marginTop: 14 }}>
            <div>
              <strong>{selected ? selected.label : scenario}</strong>
              <div style={{ marginTop: 4 }}>{selected ? selected.description : 'Controlled scenario'}.</div>
            </div>
          </div>
        </Card>

        <Card title="Deviation Result" sub="Behaviour score and category">
          {result.loading && !result.data ? <LoadingState label="Analysing behaviour..." skeleton /> : null}
          {result.error && !result.data ? <ErrorState error={result.error} onRetry={result.retry} /> : null}
          {result.data ? (
            <div>
              <div className="kv">
                <span className="kv__key">Selected scenario</span>
                <span className="kv__value">{selected ? selected.label : scenario}</span>
              </div>
              <div className="kv">
                <span className="kv__key">Behaviour deviation score</span>
                <span className="kv__value">{formatScore(result.data.behaviour_deviation_score)} / 100</span>
              </div>
              <div className="kv">
                <span className="kv__key">Deviation category</span>
                <span className="kv__value"><RiskBadge value={result.data.category}>{result.data.category}</RiskBadge></span>
              </div>
              <div className="notice notice--info" style={{ marginTop: 14 }}>
                <span>
                  A higher deviation score means the observed behaviour differs more from the normal baseline. Review the feature breakdown below to understand what changed.
                </span>
              </div>
            </div>
          ) : (
            !result.loading && !result.error ? <EmptyState title="No analysis available" hint="Select a scenario and it will be analysed automatically." /> : null
          )}
        </Card>
      </div>

      <div className="section-spacer">
        <Card title="Per-Feature Deviations" sub="Observed feature values from the selected scenario">
          {result.data && result.data.deviations ? (
            <DeviationBars deviations={result.data.deviations} />
          ) : (
            <EmptyState title="No deviation features" hint="Run a scenario to populate the per-feature comparison." />
          )}
        </Card>
      </div>
    </div>
  )
}

export default BehaviourAnalysis
