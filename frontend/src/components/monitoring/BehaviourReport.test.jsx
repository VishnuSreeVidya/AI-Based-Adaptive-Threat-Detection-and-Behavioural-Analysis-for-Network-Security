import React from 'react'
import { describe, it, expect, afterEach } from 'vitest'
import { render, screen, within } from '@testing-library/react'
import { BehaviourReport } from './BehaviourReport'
import { cleanupFetchMock } from '../../test/server'

function report(overrides = {}) {
  return {
    window_id: 'w-avail',
    risk_level: 'MEDIUM',
    detection_status: 'SUSPICIOUS',
    risk_score: 56.9,
    initial_risk_score: 50.0,
    malicious_probability: 0.567,
    anomaly_score: 0.259,
    classification: 'BENIGN',
    behaviour_deviation: 34.2,
    behaviour_category: 'MEDIUM',
    behavioural_features: { connection_count: 42 },
    baseline_comparison: [],
    suspicious_indicators: [],
    reasons: ['behaviour deviation above the normal baseline'],
    decision_trace: { risk_category: 'MEDIUM', decision: 'ALERT/VERIFY/RESTRICT' },
    allowed_actions: ['ALLOW', 'VERIFY', 'BLOCK'],
    feature_availability: {
      total: 41,
      derived_count: 30,
      controlled_default_count: 11,
      controlled_default_features: ['Header_Length', 'Drate'],
      default_policy: 'train_median_impute_contract',
    },
    ...overrides,
  }
}

function renderReport(overrides = {}) {
  return render(
    <BehaviourReport
      open
      report={report(overrides)}
      onClose={() => {}}
      onAction={() => {}}
      onRetry={() => {}}
    />
  )
}

describe('BehaviourReport feature availability', () => {
  afterEach(() => cleanupFetchMock())

  it('renders the feature availability section when the backend provides it', () => {
    renderReport()
    const dialog = screen.getByTestId('behaviour-report')

    expect(within(dialog).getByText('Feature Availability')).toBeInTheDocument()
    expect(within(dialog).getByText('Modelled features')).toBeInTheDocument()
    expect(within(dialog).getByText('41')).toBeInTheDocument()
    expect(within(dialog).getByText('Controlled defaults')).toBeInTheDocument()
    expect(within(dialog).getByText('11')).toBeInTheDocument()
    expect(within(dialog).getByText('Controlled-default features')).toBeInTheDocument()
    // Unknown keys are humanised (Header_Length -> "Header length").
    expect(within(dialog).getByText(/header length/i)).toBeInTheDocument()
  })

  it('does not render the section when feature availability is absent', () => {
    renderReport({ feature_availability: {} })
    const dialog = screen.getByTestId('behaviour-report')
    expect(within(dialog).queryByText('Feature Availability')).toBeNull()
  })
})

describe('BehaviourReport GCAE anomaly explanation', () => {
  afterEach(() => cleanupFetchMock())

  const explanation = {
    feature_space: 'model_scaled',
    total_squared_error: 4.0,
    top_contributors: [
      {
        feature: 'Duration',
        input_value: 2.0,
        reconstructed_value: 0.0,
        squared_error: 4.0,
        contribution: 1.0,
      },
    ],
    disclaimer: 'Anomaly is not proof of attack; feature contributions explain reconstruction error only.',
  }

  it('renders the explanation when the report carries it', () => {
    renderReport({ anomaly_explanation: explanation })
    const dialog = screen.getByTestId('behaviour-report')
    expect(within(dialog).getByText('GCAE Anomaly Explanation')).toBeInTheDocument()
    expect(within(dialog).getByText('Duration')).toBeInTheDocument()
    expect(within(dialog).getByText(/anomaly is not proof of attack/i)).toBeInTheDocument()
  })

  it('does not render the section when the explanation is absent', () => {
    renderReport({ anomaly_explanation: {} })
    const dialog = screen.getByTestId('behaviour-report')
    expect(within(dialog).queryByText('GCAE Anomaly Explanation')).toBeNull()
  })
})

describe('BehaviourReport linked sandbox verification', () => {
  afterEach(() => cleanupFetchMock())

  const sandbox = {
    evidence_type: 'controlled_sandbox_simulation',
    scenario: 'HIGH_FILE_ACTIVITY',
    behaviour_deviation_score: 73.0,
    category: 'HIGH',
    top_contributors: [{ feature: 'file_count', contribution: 3.4 }],
    feature_deviations: [
      { feature: 'file_count', current_value: 5, baseline_mean: 1.6, absolute_difference: 3.4, normalized_deviation: 3.05 },
    ],
    disclaimer: 'Controlled sandbox simulation only. This is not malware execution and is not proof of an attack.',
  }

  it('renders linked sandbox evidence when present', () => {
    renderReport({ sandbox_verification: sandbox })
    const dialog = screen.getByTestId('behaviour-report')
    expect(within(dialog).getByText('Linked Sandbox Verification')).toBeInTheDocument()
    expect(within(dialog).getByText('controlled_sandbox_simulation')).toBeInTheDocument()
    expect(within(dialog).getByText('HIGH_FILE_ACTIVITY')).toBeInTheDocument()
    expect(within(dialog).getByText(/not malware execution/i)).toBeInTheDocument()
  })

  it('does not render the section when no linked evidence exists', () => {
    renderReport({ sandbox_verification: {} })
    const dialog = screen.getByTestId('behaviour-report')
    expect(within(dialog).queryByText('Linked Sandbox Verification')).toBeNull()
  })
})
