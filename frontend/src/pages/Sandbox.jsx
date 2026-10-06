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

export function Sandbox() {
  const [scenario, setScenario] = useState('NORMAL_BEHAVIOUR')

  const result = useApiRequest((scenarioId) => api.behaviour({ scenario: scenarioId, features: {} }), { lazy: true })

  const runScenario = (id) => {
    setScenario(id)
    result.trigger(id)
  }

  return (
    <div>
      <PageHead
        title="Sandbox Analysis"
        desc="Controlled Phase 6 scenarios executed by the backend sandbox. The frontend only selects predefined scenarios — it can never upload or execute arbitrary code."
      />

      <div className="notice notice--warn" style={{ marginBottom: 14 }}>
        <Badge tone="high" dot={false}>SAFETY</Badge>
        <span>
          This interface is limited to the backend-controlled scenarios below. It provides{' '}
          <strong>no</strong> file upload, no arbitrary executable, no shell command, no Python script and no
          host path access. All analysis happens inside the existing safe sandbox.
        </span>
      </div>

      <div className="grid grid--2">
        <Card title="Controlled Scenarios" sub="POST /api/v1/behaviour/sandbox">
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
          <div style={{ marginTop: 12, fontSize: 12.5, color: 'var(--text-muted)' }}>
            <strong>{SCENARIOS.find((s) => s.id === scenario)?.label}</strong> —{' '}
            {SCENARIOS.find((s) => s.id === scenario)?.description}
          </div>
        </Card>

        <Card title="Sandbox Result" sub="behaviour evidence · risk / deviation">
          {result.loading && !result.data ? <LoadingState label="Running scenario in sandbox…" skeleton /> : null}
          {result.error && !result.data ? <ErrorState error={result.error} onRetry={() => runScenario(scenario)} /> : null}
          {result.data ? (
            <div>
              <div className="kv"><span className="kv__key">Scenario</span><span className="kv__value">{result.data.deviations?.scenario_id || scenario}</span></div>
              <div className="kv"><span className="kv__key">Behaviour deviation score</span><span className="kv__value">{formatScore(result.data.behaviour_deviation_score)} / 100</span></div>
              <div className="kv"><span className="kv__key">Deviation category</span><span className="kv__value"><RiskBadge value={result.data.category}>{result.data.category}</RiskBadge></span></div>
            </div>
          ) : (
            <EmptyState title="No analysis available" hint="Select a scenario above to run it inside the safe sandbox." />
          )}
        </Card>
      </div>

      <div style={{ marginTop: 14 }}>
        <Card title="Feature Summary" sub="aggregated evidence returned by the backend">
          {result.data && result.data.deviations ? (
            <DeviationBars deviations={result.data.deviations} />
          ) : (
            <EmptyState title="No feature evidence" hint="Run a scenario to populate the feature summary." />
          )}
        </Card>
      </div>
    </div>
  )
}

export default Sandbox