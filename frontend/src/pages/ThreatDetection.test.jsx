import React from 'react'
import { describe, it, expect, afterEach } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { ThreatDetection } from './ThreatDetection'
import { installFetchMock, jsonResponse, cleanupFetchMock } from '../test/server'

// Response shape of POST /api/v1/detection/analyze including the Step 4
// explainability fields (already computed by the pipeline).
const DETECTION = {
  malicious_probability: 0.8,
  classification: 'MALICIOUS',
  anomaly_score: 0.9,
  initial_risk_score: 64.0,
  initial_risk_category: 'MEDIUM',
  missing_feature_count: 0,
  benign_probability: 0.2,
  confidence: 0.8,
  reconstruction_error: 0.5,
  is_anomalous: true,
  anomaly_score_threshold: 0.09,
}

const RISK_EVALUATION = {
  initial_risk_score: 62,
  behaviour_deviation_score: 72,
  behavioural_adjustment: 21.5,
  refined_risk_score: 83.5,
  risk_category: 'HIGH',
  decision: 'BLOCK',
}

function routes(overrides = {}) {
  return {
    'POST /api/v1/detection/analyze': jsonResponse(DETECTION),
    'POST /api/v1/risk/evaluate': jsonResponse(RISK_EVALUATION),
    ...overrides,
  }
}

async function runDetection() {
  await userEvent.click(screen.getByRole('button', { name: 'Run Detection' }))
}

describe('ThreatDetection explainability fields', () => {
  afterEach(() => cleanupFetchMock())

  it('renders the new detection fields with clear labels', async () => {
    installFetchMock(routes())
    render(<ThreatDetection />)
    await runDetection()

    expect(await screen.findByText('Benign probability')).toBeInTheDocument()
    expect(screen.getByText('Classifier confidence')).toBeInTheDocument()
    expect(screen.getByText('Reconstruction error')).toBeInTheDocument()
    expect(screen.getByText('Anomaly score threshold')).toBeInTheDocument()
    expect(
      screen.getByText('Anomaly flag (reconstruction error > threshold)')
    ).toBeInTheDocument()
  })

  it('shows the numeric values returned by the backend', async () => {
    installFetchMock(routes())
    render(<ThreatDetection />)
    await runDetection()

    // malicious_probability 0.8 and confidence 0.8 both render as 80%.
    expect((await screen.findAllByText('80%')).length).toBeGreaterThanOrEqual(2)
    expect(screen.getByText('20%')).toBeInTheDocument() // benign probability
    expect(screen.getByText('Anomalous')).toBeInTheDocument()
    expect(screen.getByText('0.5000')).toBeInTheDocument() // reconstruction error
    expect(screen.getByText('0.0900')).toBeInTheDocument() // anomaly threshold
  })

  it('explains that an anomaly score does not confirm malicious activity', async () => {
    installFetchMock(routes())
    render(<ThreatDetection />)

    expect(
      screen.getByText(/does not, by itself, confirm malicious activity/i)
    ).toBeInTheDocument()
  })

  it('renders the GCAE per-feature anomaly explanation when provided', async () => {
    installFetchMock(
      routes({
        'POST /api/v1/detection/analyze': jsonResponse({
          ...DETECTION,
          anomaly_explanation: {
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
          },
        }),
      })
    )
    render(<ThreatDetection />)
    await runDetection()

    expect(
      await screen.findByText('Why the GCAE reconstruction error occurred')
    ).toBeInTheDocument()
    expect(screen.getByText('Duration')).toBeInTheDocument()
    expect(screen.getByText(/model-scaled feature space/i)).toBeInTheDocument()
    expect(screen.getByText(/anomaly is not proof of attack/i)).toBeInTheDocument()
  })

  it('renders placeholders when the optional fields are absent', async () => {
    installFetchMock(
      routes({
        'POST /api/v1/detection/analyze': jsonResponse({
          ...DETECTION,
          benign_probability: null,
          confidence: null,
          reconstruction_error: null,
          is_anomalous: null,
          anomaly_score_threshold: null,
        }),
      })
    )
    render(<ThreatDetection />)
    await runDetection()

    await screen.findByText('Classifier confidence')
    expect(screen.getAllByText('—').length).toBeGreaterThanOrEqual(3)
  })

  it('renders the complete Adaptive Risk Evaluation section with all four inputs', () => {
    installFetchMock(routes())
    render(<ThreatDetection />)

    expect(screen.getByText('Adaptive Risk Evaluation')).toBeInTheDocument()
    expect(screen.getByLabelText('Initial Risk Score (0–100)')).toHaveValue(62)
    expect(screen.getByLabelText('Malicious Probability (0–1)')).toHaveValue(0.8)
    expect(screen.getByLabelText('Anomaly Score (0–1)')).toHaveValue(0.7)
    expect(screen.getByLabelText('Behaviour Deviation Score (0–100)')).toHaveValue(72)
    expect(screen.getByRole('button', { name: 'Evaluate Adaptive Risk' })).toBeInTheDocument()
    expect(screen.getByText(/Run an evaluation to see the Phase 8 adaptive risk result/i)).toBeInTheDocument()
    expect(screen.queryByText('Adaptive Risk Refinement')).toBeNull()
  })

  it('evaluates adaptive risk through the real endpoint and renders the gauge and breakdown', async () => {
    const fetchMock = installFetchMock(routes())
    render(<ThreatDetection />)

    await userEvent.click(screen.getByRole('button', { name: 'Evaluate Adaptive Risk' }))

    await waitFor(() => {
      const riskCall = fetchMock.mock.calls.find(([input, init]) => (
        new URL(String(input)).pathname === '/api/v1/risk/evaluate' && init.method === 'POST'
      ))
      expect(riskCall).toBeDefined()
      expect(JSON.parse(riskCall[1].body)).toEqual({
        initial_risk_score: 62,
        malicious_probability: 0.8,
        anomaly_score: 0.7,
        behaviour_deviation_score: 72,
      })
    })

    expect(await screen.findByRole('img', { name: /Risk score 83.5 out of 100/i })).toBeInTheDocument()
    expect(screen.getByText('Initial Risk')).toBeInTheDocument()
    expect(screen.getByText('Behaviour Deviation')).toBeInTheDocument()
    expect(screen.getByText('Behavioural Adjustment')).toBeInTheDocument()
    expect(screen.getByText('Refined Risk')).toBeInTheDocument()
    expect(screen.getByText('Risk Category')).toBeInTheDocument()
    expect(screen.getByText('Decision')).toBeInTheDocument()
    expect(screen.getByText('BLOCK')).toBeInTheDocument()
    expect(screen.getAllByText('83.5').length).toBeGreaterThanOrEqual(1)
  })

  it('shows the risk evaluation error state without rendering a fake result', async () => {
    installFetchMock(
      routes({
        'POST /api/v1/risk/evaluate': jsonResponse({ detail: 'Risk service unavailable' }, 503),
      })
    )
    render(<ThreatDetection />)

    await userEvent.click(screen.getByRole('button', { name: 'Evaluate Adaptive Risk' }))

    expect(await screen.findByRole('alert')).toHaveTextContent('Risk service unavailable')
    expect(screen.queryByRole('img', { name: /Risk score/i })).toBeNull()
    expect(screen.queryByText('Initial Risk')).toBeNull()
  })
})
