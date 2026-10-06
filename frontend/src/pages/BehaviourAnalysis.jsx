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

  // Re-run when a new scenario is selected (+ run).
  const selected = SCENARIOS.find((s) => s.id === scenario)

  return (
    <div>
      <PageHead
        title="Behaviour Analysis"
        desc="Observed behaviour against the Phase 7 behaviour baseline. Deviation scores and per-feature evidence are returned by the backend — no values are invented here."
      />

      <div className="grid grid--2">
        <Card title="Scenario" sub="POST /api/v1/behaviour/analyze">
          <p style={{ marginTop: 0, color: 'var(--text-muted)', fontSize: 12.5, marginBottom: 12 }}>
            Choose a controlled Phase 6 scenario. The backend generates the evidence inside the sandbox and
            compares it to the behavioural baseline.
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
          <div style={{ marginTop: 12, fontSize: 12.5, color: 'var(--text-muted)' }}>
            <strong>{selected ? selected.label : scenario}</strong> — {selected ? selected.description : 'Controlled scenario'}.
          </div>
        </Card>

        <Card title="Deviation Result" sub="behaviour score · category · features">
          {result.loading && !result.data ? <LoadingState label="Analysing behaviour…" skeleton /> : null}
          {result.error && !result.data ? <ErrorState error={result.error} onRetry={result.retry} /> : null}
          {result.data ? (
            <div>
              <div className="kv">
                <span className="kv__key">Behaviour deviation score</span>
                <span className="kv__value">{formatScore(result.data.behaviour_deviation_score)} / 100</span>
              </div>
              <div className="kv">
                <span className="kv__key">Deviation category</span>
                <span className="kv__value"><RiskBadge value={result.data.category}>{result.data.category}</RiskBadge></span>
              </div>
              <div className="notice notice--info" style={{ marginTop: 8 }}>
                An emphasis bar below is drawn from the max feature in this response only; it preserves the
                relative shape of the behaviour evidence, never scales the deviation score itself.
              </div>
            </div>
          ) : (
            <EmptyState title="No analysis available" hint="Select a scenario and it will be analysed automatically." />
          )}
        </Card>
      </div>

      <div style={{ marginTop: 14 }}>
        <Card title="Per-Feature Deviations" sub={`features returned in the ${result.data ? 'latest' : ''} backend response`}>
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