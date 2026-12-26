import React from 'react'
import { formatScore, riskDisplay, cn } from '../../utils/format'

/**
 * Vertical decision-trace / explanation flow used on the Dashboard and
 * Risk pages. Values are the actual numbers returned by the backend.
 */
export function RiskFlow({ model }) {
  if (!model) return null
  const steps = [
    { label: 'Initial Risk', value: formatScore(model.initial_risk_score), tone: riskDisplay(model.initial_risk_score) },
    { label: 'Behaviour Deviation', value: formatScore(model.behaviour_deviation_score), tone: riskDisplay(model.behaviour_deviation_score) },
    {
      label: 'Behavioural Adjustment',
      value: `${model.behavioural_adjustment >= 0 ? '+' : '−'}${formatScore(Math.abs(model.behavioural_adjustment))}`,
      tone: null,
    },
    {
      label: 'Refined Risk',
      value: formatScore(model.refined_risk_score),
      tone: riskDisplay(model.refined_risk_score),
      highlight: true,
    },
    { label: 'Risk Category', value: model.risk_category || '—', tone: riskDisplay(model.refined_risk_score) },
    { label: 'Decision', value: model.decision || '—', tone: riskDisplay(model.refined_risk_score) },
  ]
  return (
    <div className="flow" aria-label="Adaptive risk decision trace">
      {steps.map((s, i) => (
        <React.Fragment key={s.label}>
          {i > 0 ? <div className="flow__arrow" aria-hidden="true">↓</div> : null}
          <div className={cn('flow__step', s.highlight && 'flow__step--highlight')}>
            <span className="flow__step-label">{s.label}</span>
            <span className="flow__step-value">{s.value}</span>
            {s.tone ? (
              <span className="flow__step-detail">
                <span className={cn('dot', s.tone.dotClass)} aria-hidden="true" /> {s.tone.label}
              </span>
            ) : null}
          </div>
        </React.Fragment>
      ))}
    </div>
  )
}

export default RiskFlow

