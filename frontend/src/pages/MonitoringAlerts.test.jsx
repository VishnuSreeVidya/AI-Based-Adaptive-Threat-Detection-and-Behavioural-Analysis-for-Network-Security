import React from 'react'
import { describe, it, expect, afterEach } from 'vitest'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { Monitoring } from './Monitoring'
import { installFetchMock, jsonResponse, cleanupFetchMock } from '../test/server'

function snapshot(overrides = {}) {
  return {
    decision: 'ALLOW',
    risk_category: 'LOW',
    risk_score: 21.2,
    detection_status: 'NORMAL',
    behaviour_deviation: 5.0,
    anomaly_score: 0.006,
    malicious_probability: 0.037,
    classification: 'BENIGN',
    ...overrides,
  }
}

// Real backend snapshot shape (activity_tracking_service._snapshot): uses
// refined_risk_score / behaviour_deviation_score (not risk_score / behaviour_deviation).
function backendSnapshot(overrides = {}) {
  return {
    window_id: 'w1',
    timestamp: 1700000000,
    decision: 'ALLOW',
    risk_category: 'LOW',
    refined_risk_score: 21.2,
    initial_risk_score: 10.0,
    detection_status: 'NORMAL',
    behaviour_deviation_score: 5.0,
    behaviour_category: 'LOW',
    anomaly_score: 0.006,
    malicious_probability: 0.037,
    classification: 'BENIGN',
    behaviour_features: {},
    behaviour_feature_deviations: {},
    behaviour_top_contributors: [],
    reasons: [],
    decision_trace: {},
    ...overrides,
  }
}

function alert(overrides = {}) {
  const original = snapshot()
  const updated = snapshot({
    decision: 'ALERT/VERIFY/RESTRICT',
    risk_category: 'MEDIUM',
    risk_score: 56.9,
    detection_status: 'SUSPICIOUS',
    behaviour_deviation: 34.0,
    anomaly_score: 0.259,
    malicious_probability: 0.567,
  })
  return {
    alert_id: 'alert-1',
    activity_id: 'ACT-CONTROLLED-DEMO',
    type: 'BEHAVIOUR_CHANGE_AFTER_ALLOW',
    escalation: 'INITIAL_CHANGE',
    severity: 'MEDIUM',
    detection_status: 'SUSPICIOUS',
    threat_verdict: 'SUSPICIOUS_UNVERIFIED',
    created_at: 1700000060,
    updated_at: 1700000060,
    first_seen: 1700000000,
    latest_observation: 1700000060,
    previous: original,
    current: updated,
    behaviour_change: {
      deviation_before: 5.0,
      deviation_after: 34.0,
      risk_score_before: 21.2,
      risk_score_after: 56.9,
      feature_changes: [
        {
          feature: 'connection_count',
          baseline_value: 5,
          current_value: 42,
          absolute_change: 37,
          relative_change: 7.4,
        },
      ],
    },
    observation_count: 2,
    window_id: 'w2',
    explanation:
      'Activity ACT-CONTROLLED-DEMO was initially observed as LOW risk and allowed; it is now MEDIUM risk.',
    original_analysis: original,
    updated_analysis: updated,
    active: true,
    resolved_at: null,
    ...overrides,
  }
}

function routeMap({ alerts = [], activities = [] } = {}) {
  return {
    'GET /api/v1/monitoring/status': jsonResponse({ state: 'RUNNING', events_count: 2, results_count: 2 }),
    'GET /api/v1/monitoring/active': jsonResponse({
      events: [
        {
          timestamp: 1700000000,
          window_id: 'w1',
          activity_id: 'ACT-CONTROLLED-DEMO',
          refined_risk_score: 21.2,
          risk_category: 'LOW',
          detection_status: 'NORMAL',
          decision: 'ALLOW',
        },
      ],
    }),
    'GET /api/v1/monitoring/history': jsonResponse({ events: [] }),
    'GET /api/v1/monitoring/timeline?limit=200': jsonResponse({ entries: [], count: 0, truncated: false, limit: 200 }),
    'GET /api/v1/monitoring/alerts': jsonResponse({ alerts }),
    'GET /api/v1/monitoring/activities': jsonResponse({ activities }),
  }
}

describe('Monitoring behaviour alerts (Core Idea 2 UI)', () => {
  afterEach(() => cleanupFetchMock())

  it('shows an empty alerts state when there are none', async () => {
    installFetchMock(routeMap())
    render(<Monitoring />)
    expect(await screen.findByText('No behaviour-change alerts')).toBeInTheDocument()
  })

  it('lists a post-ALLOW behaviour-change alert with previous and current decisions', async () => {
    installFetchMock(routeMap({ alerts: [alert()] }))
    render(<Monitoring />)
    const table = await screen.findByTestId('alerts-table')
    expect(within(table).getByText('ACT-CONTROLLED-DEMO')).toBeInTheDocument()
    expect(within(table).getByText('ALLOW (21.2)')).toBeInTheDocument()
    expect(within(table).getByText('ALERT/VERIFY/RESTRICT (56.9)')).toBeInTheDocument()
    expect(within(table).getByText('ACTIVE')).toBeInTheDocument()
  })

  it('shows the activity column in active monitoring', async () => {
    installFetchMock(routeMap())
    render(<Monitoring />)
    const activeTable = await screen.findByTestId('active-table')
    expect(within(activeTable).getByText('ACT-CONTROLLED-DEMO')).toBeInTheDocument()
    expect(within(activeTable).getByText('Activity')).toBeInTheDocument()
  })

  it('renders one ACTIVE and one superseded RESOLVED entry for a single incident', async () => {
    const superseded = alert({
      alert_id: 'alert-0',
      escalation: 'INITIAL_CHANGE',
      active: false,
      resolved_at: 1700000060,
      resolved_reason: 'SUPERSEDED',
      superseded_by: 'alert-1',
    })
    const escalated = alert({
      alert_id: 'alert-1',
      escalation: 'RISK_ESCALATION',
      severity: 'HIGH',
      active: true,
    })
    installFetchMock(routeMap({ alerts: [escalated, superseded] }))
    render(<Monitoring />)
    const table = await screen.findByTestId('alerts-table')
    expect(within(table).getAllByText('ACTIVE')).toHaveLength(1)
    expect(within(table).getAllByText('RESOLVED')).toHaveLength(1)
  })

  it('opens an alert and shows the original and updated analysis', async () => {
    installFetchMock(routeMap({ alerts: [alert()] }))
    render(<Monitoring />)
    const table = await screen.findByTestId('alerts-table')
    await userEvent.click(within(table).getByRole('button', { name: 'View' }))

    const dialog = await screen.findByTestId('alert-detail')
    expect(within(dialog).getByText('Behaviour Change Alert')).toBeInTheDocument()
    expect(within(dialog).getByText('Original (allowed) vs Updated analysis')).toBeInTheDocument()
    expect(within(dialog).getByText('Behaviour change vs activity baseline')).toBeInTheDocument()
    expect(within(dialog).getByText(/initially observed as LOW risk/i)).toBeInTheDocument()
    // Both analyses are present.
    expect(within(dialog).getAllByText('Original decision').length).toBeGreaterThan(0)
    expect(within(dialog).getAllByText('Updated decision').length).toBeGreaterThan(0)
  })

  it('renders Original/Updated analysis panels using backend snapshot schema fields', async () => {
    // Real backend contract: previous/current use summary keys (risk_score,
    // behaviour_deviation) while original_analysis/updated_analysis use snapshot
    // keys (refined_risk_score, behaviour_deviation_score).
    const original = backendSnapshot({
      window_id: 'w1',
      decision: 'ALLOW',
      risk_category: 'LOW',
      refined_risk_score: 21.2,
      detection_status: 'NORMAL',
      behaviour_deviation_score: 5.0,
      anomaly_score: 0.006,
      malicious_probability: 0.037,
    })
    const updated = backendSnapshot({
      window_id: 'w2',
      timestamp: 1700000060,
      decision: 'ALERT/VERIFY/RESTRICT',
      risk_category: 'MEDIUM',
      refined_risk_score: 56.9,
      detection_status: 'SUSPICIOUS',
      behaviour_deviation_score: 34.0,
      anomaly_score: 0.259,
      malicious_probability: 0.567,
    })
    installFetchMock(
      routeMap({
        alerts: [
          alert({
            previous: snapshot({ risk_score: 21.2, behaviour_deviation: 5.0 }),
            current: snapshot({
              decision: 'ALERT/VERIFY/RESTRICT',
              risk_category: 'MEDIUM',
              risk_score: 56.9,
              detection_status: 'SUSPICIOUS',
              behaviour_deviation: 34.0,
              anomaly_score: 0.259,
              malicious_probability: 0.567,
            }),
            original_analysis: original,
            updated_analysis: updated,
          }),
        ],
      })
    )
    render(<Monitoring />)
    const table = await screen.findByTestId('alerts-table')
    await userEvent.click(within(table).getByRole('button', { name: 'View' }))

    const dialog = await screen.findByTestId('alert-detail')
    // Original panel (backend snapshot schema)
    expect(within(dialog).getByText('Original risk')).toBeInTheDocument()
    expect(within(dialog).getByText('LOW (21.2)')).toBeInTheDocument()
    expect(within(dialog).getByText('Original behaviour deviation')).toBeInTheDocument()
    // Updated panel (backend snapshot schema)
    expect(within(dialog).getByText('Updated risk')).toBeInTheDocument()
    expect(within(dialog).getByText('MEDIUM (56.9)')).toBeInTheDocument()
    expect(within(dialog).getByText('Updated behaviour deviation')).toBeInTheDocument()
    // Values are rendered (not the missing-value em dash). Use the exact formatted numbers.
    expect(within(dialog).getAllByText('5').length).toBeGreaterThan(0)
    expect(within(dialog).getAllByText('34').length).toBeGreaterThan(0)
  })

  it('keeps snapshot panel values missing-safe when scores are absent', async () => {
    const original = backendSnapshot({
      refined_risk_score: undefined,
      behaviour_deviation_score: undefined,
      risk_category: 'LOW',
    })
    const updated = backendSnapshot({
      refined_risk_score: null,
      behaviour_deviation_score: null,
      risk_category: 'MEDIUM',
      detection_status: 'SUSPICIOUS',
    })
    installFetchMock(
      routeMap({
        alerts: [
          alert({
            // Keep summary values present so this only proves snapshot mapping is safe.
            previous: snapshot({ risk_score: 21.2, behaviour_deviation: 5.0 }),
            current: snapshot({
              decision: 'ALERT/VERIFY/RESTRICT',
              risk_category: 'MEDIUM',
              risk_score: 56.9,
              detection_status: 'SUSPICIOUS',
              behaviour_deviation: 34.0,
            }),
            original_analysis: original,
            updated_analysis: updated,
          }),
        ],
      })
    )
    render(<Monitoring />)
    await userEvent.click(within(await screen.findByTestId('alerts-table')).getByRole('button', { name: 'View' }))
    const dialog = await screen.findByTestId('alert-detail')
    // No invented scores: missing snapshot scores render as em dash, not 0 / fabricated values.
    expect(within(dialog).getByText('Original risk')).toBeInTheDocument()
    expect(within(dialog).getByText('LOW (—)')).toBeInTheDocument()
    expect(within(dialog).getByText('Updated risk')).toBeInTheDocument()
    expect(within(dialog).getByText('MEDIUM (—)')).toBeInTheDocument()
    // Deviation rows also fall back to em dash.
    const deviations = within(dialog).getAllByText('—')
    expect(deviations.length).toBeGreaterThanOrEqual(2)
  })

  it('flags an anomaly alert as unverified rather than a confirmed attack', async () => {
    installFetchMock(
      routeMap({
        alerts: [
          alert({
            detection_status: 'ANOMALOUS',
            threat_verdict: 'ANOMALOUS_UNVERIFIED',
            severity: 'HIGH',
            current: snapshot({
              decision: 'BLOCK',
              risk_category: 'HIGH',
              risk_score: 90.7,
              detection_status: 'ANOMALOUS',
              anomaly_score: 0.95,
              malicious_probability: 0.1,
            }),
            updated_analysis: snapshot({
              decision: 'BLOCK',
              risk_category: 'HIGH',
              risk_score: 90.7,
              detection_status: 'ANOMALOUS',
            }),
          }),
        ],
      })
    )
    render(<Monitoring />)
    const table = await screen.findByTestId('alerts-table')
    await userEvent.click(within(table).getByRole('button', { name: 'View' }))
    const dialog = await screen.findByTestId('alert-detail')
    expect(within(dialog).getAllByText('ANOMALOUS').length).toBeGreaterThan(0)
    expect(within(dialog).getByText(/not a confirmed attack/i)).toBeInTheDocument()
  })

  function reassessment(overrides = {}) {
    return {
      current_refined_risk_score: 56.9,
      current_risk_category: 'MEDIUM',
      current_decision: 'ALERT/VERIFY/RESTRICT',
      historical_peak_risk_score: 91.3,
      historical_peak_risk_category: 'HIGH',
      historical_peak_window_id: 'w2',
      risk_trend: [
        { window_id: 'w1', timestamp: 1700000000, refined_risk_score: 21.2, risk_category: 'LOW', decision: 'ALLOW', detection_status: 'NORMAL', behaviour_deviation_score: 5.0 },
        { window_id: 'w2', timestamp: 1700000060, refined_risk_score: 91.3, risk_category: 'HIGH', decision: 'BLOCK', detection_status: 'KNOWN ATTACK', behaviour_deviation_score: 76.0 },
        { window_id: 'w3', timestamp: 1700000120, refined_risk_score: 56.9, risk_category: 'MEDIUM', decision: 'ALERT/VERIFY/RESTRICT', detection_status: 'SUSPICIOUS', behaviour_deviation_score: 34.0 },
      ],
      observation_count: 3,
      sufficient_history: true,
      insufficient_history: false,
      feature_changes: [
        { feature: 'connection_count', baseline_value: 5, current_value: 42, absolute_change: 37, relative_change: 7.4 },
      ],
      method: 'max(current_refined_risk, historical_peak_risk)',
      reassessed_risk_score: 91.3,
      reassessed_risk_category: 'HIGH',
      context_only: true,
      replaces_current_risk: false,
      changes_decisions: false,
      disclaimer:
        'Historical reassessment is contextual evidence only. It uses stored observations for this activity and does not replace the current model risk score or change ALLOW/VERIFY/BLOCK decisions.',
      ...overrides,
    }
  }

  it('shows historical reassessment in alert detail without replacing current risk', async () => {
    installFetchMock(
      routeMap({ alerts: [alert({ historical_reassessment: reassessment() })] })
    )
    render(<Monitoring />)
    await userEvent.click(within(await screen.findByTestId('alerts-table')).getByRole('button', { name: 'View' }))

    const dialog = await screen.findByTestId('alert-detail')
    expect(within(dialog).getByText('Historical reassessment')).toBeInTheDocument()
    const summary = within(dialog).getByTestId('historical-reassessment-summary')
    expect(within(summary).getByText('Current refined risk')).toBeInTheDocument()
    expect(within(summary).getByText('MEDIUM (56.9)')).toBeInTheDocument()
    expect(within(summary).getByText('Historical peak risk')).toBeInTheDocument()
    expect(within(summary).getByText('HIGH (91.3)')).toBeInTheDocument()
    expect(within(summary).getByText('Available observations')).toBeInTheDocument()
    expect(within(summary).getByText('3')).toBeInTheDocument()
    expect(within(summary).getByText('max(current_refined_risk, historical_peak_risk)')).toBeInTheDocument()

    const disclaimer = within(dialog).getByTestId('historical-reassessment-disclaimer')
    expect(disclaimer).toHaveTextContent(/contextual evidence only/i)
    expect(disclaimer).toHaveTextContent(/does not replace the current model risk/i)

    const trend = within(dialog).getByTestId('historical-risk-trend')
    expect(within(trend).getByText('w1')).toBeInTheDocument()
    expect(within(trend).getByText('w2')).toBeInTheDocument()
    expect(within(trend).getByText('91.3')).toBeInTheDocument()

    const featureTable = within(dialog).getByTestId('historical-feature-changes')
    expect(within(featureTable).getByText('Connections')).toBeInTheDocument()
    expect(within(featureTable).getByText('42.00')).toBeInTheDocument()
    // Existing alert decision/risk fields are still shown unchanged.
    expect(within(dialog).getAllByText('ALERT/VERIFY/RESTRICT (56.9)').length).toBeGreaterThan(0)
  })

  it('shows loaded activity backtracking reassessment and insufficient-history hint', async () => {
    const activityDetail = {
      activity: { activity_id: 'ACT-CONTROLLED-DEMO', current_risk_score: 30.0 },
      observations: [],
      alerts: [],
      historical_reassessment: reassessment({
        current_refined_risk_score: 30.0,
        current_risk_category: 'MEDIUM',
        historical_peak_risk_score: 91.3,
        historical_peak_risk_category: 'HIGH',
        observation_count: 2,
        sufficient_history: true,
        insufficient_history: false,
      }),
      backtracking: {
        observation_count: 2,
        peak_risk_score: 91.3,
        peak_risk_category: 'HIGH',
        reassessed_risk: {
          score: 91.3,
          category: 'HIGH',
          note: 'Historical context only; does not mutate the pipeline risk score.',
        },
        timeline: [
          { window_id: 'w2', timestamp: 1700000060, risk_category: 'HIGH', decision: 'BLOCK', behaviour_deviation_score: 76.0 },
        ],
      },
    }
    installFetchMock({
      ...routeMap({ alerts: [alert()] }),
      'GET /api/v1/monitoring/activities/ACT-CONTROLLED-DEMO': jsonResponse(activityDetail),
    })
    render(<Monitoring />)
    await userEvent.click(within(await screen.findByTestId('alerts-table')).getByRole('button', { name: 'View' }))
    const dialog = await screen.findByTestId('alert-detail')
    await userEvent.click(within(dialog).getByRole('button', { name: 'View activity history' }))

    expect(await within(dialog).findByText('Historical reassessment')).toBeInTheDocument()
    expect(within(dialog).getByText('Historical behavioural backtracking')).toBeInTheDocument()
    const summary = within(dialog).getByTestId('historical-reassessment-summary')
    expect(within(summary).getByText('MEDIUM (30)')).toBeInTheDocument()
    expect(within(summary).getByText('HIGH (91.3)')).toBeInTheDocument()
    expect(within(summary).getByText('2')).toBeInTheDocument()
  })

  it('keeps acknowledge, resolve and reopen alert lifecycle controls working', async () => {
    const fetchMock = installFetchMock({
      ...routeMap({ alerts: [alert()] }),
      'POST /api/v1/monitoring/alerts/alert-1/acknowledge': jsonResponse(
        alert({ acknowledged: true, acknowledged_at: 1700000100, acknowledged_by: 'dashboard-user' })
      ),
      'POST /api/v1/monitoring/alerts/alert-1/resolve': jsonResponse(
        alert({ acknowledged: true, active: false, resolved_at: 1700000200, resolved_reason: 'MANUALLY_RESOLVED' })
      ),
      'POST /api/v1/monitoring/alerts/alert-1/reopen': jsonResponse(
        alert({ acknowledged: true, active: true, resolved_at: null, resolved_reason: null })
      ),
    })
    render(<Monitoring />)
    await userEvent.click(within(await screen.findByTestId('alerts-table')).getByRole('button', { name: 'View' }))
    const dialog = await screen.findByTestId('alert-detail')

    await userEvent.click(within(dialog).getByRole('button', { name: 'Acknowledge alert' }))
    await waitFor(() =>
      expect(fetchMock).toHaveBeenCalledWith(
        expect.stringContaining('/api/v1/monitoring/alerts/alert-1/acknowledge'),
        expect.objectContaining({ method: 'POST' })
      )
    )
    await waitFor(() => expect(within(dialog).queryByRole('button', { name: 'Acknowledge alert' })).toBeNull())

    await userEvent.click(within(dialog).getByRole('button', { name: 'Resolve alert' }))
    await waitFor(() =>
      expect(fetchMock).toHaveBeenCalledWith(
        expect.stringContaining('/api/v1/monitoring/alerts/alert-1/resolve'),
        expect.objectContaining({ method: 'POST' })
      )
    )
    const reopenButton = await within(dialog).findByRole('button', { name: 'Reopen alert' })
    await userEvent.click(reopenButton)
    await waitFor(() =>
      expect(fetchMock).toHaveBeenCalledWith(
        expect.stringContaining('/api/v1/monitoring/alerts/alert-1/reopen'),
        expect.objectContaining({ method: 'POST' })
      )
    )
    expect(await within(dialog).findByRole('button', { name: 'Resolve alert' })).toBeInTheDocument()
  })
})
