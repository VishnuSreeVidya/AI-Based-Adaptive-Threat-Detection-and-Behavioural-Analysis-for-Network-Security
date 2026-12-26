import React from 'react'
import { describe, it, expect, afterEach } from 'vitest'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { Monitoring } from './Monitoring'
import { installFetchMock, jsonResponse, cleanupFetchMock } from '../test/server'

const EVENTS = [
  {
    timestamp: 1700000000,
    window_id: 'w-low',
    malicious_probability: 0.037,
    anomaly_score: 0.006,
    refined_risk_score: 21.2,
    risk_category: 'LOW',
    detection_status: 'NORMAL',
    decision: 'ALLOW',
  },
  {
    timestamp: 1700000060,
    window_id: 'w-med',
    malicious_probability: 0.567,
    anomaly_score: 0.259,
    refined_risk_score: 56.9,
    risk_category: 'MEDIUM',
    detection_status: 'SUSPICIOUS',
    decision: 'ALERT/VERIFY/RESTRICT',
  },
  {
    timestamp: 1700000120,
    window_id: 'w-high',
    malicious_probability: 0.721,
    anomaly_score: 1.0,
    refined_risk_score: 91.3,
    risk_category: 'HIGH',
    detection_status: 'KNOWN ATTACK',
    decision: 'BLOCK',
  },
]

function report(overrides = {}) {
  const base = {
    window_id: 'w-med',
    timestamp: 1700000060,
    source_scenario: 'SUSPICIOUS',
    risk_level: 'MEDIUM',
    detection_status: 'SUSPICIOUS',
    risk_score: 56.9,
    initial_risk_score: 50.0,
    behavioural_adjustment: 6.9,
    malicious_probability: 0.567,
    anomaly_score: 0.259,
    classification: 'BENIGN',
    behaviour_deviation: 34.2,
    behaviour_category: 'MEDIUM',
    behavioural_features: { connection_count: 42, data_volume: 8192 },
    baseline_comparison: [
      {
        feature: 'connection_count',
        current_value: 42,
        baseline_mean: 8,
        absolute_difference: 34,
        normalized_deviation: 3.1,
      },
    ],
    suspicious_indicators: [{ feature: 'connection_count', contribution: 2.4 }],
    reasons: ['behaviour deviation above the normal baseline'],
    decision_trace: {
      initial_risk_score: 50.0,
      behaviour_deviation_score: 34.2,
      behavioural_adjustment: 6.9,
      refined_risk_score: 56.9,
      risk_category: 'MEDIUM',
      decision: 'ALERT/VERIFY/RESTRICT',
      reasons: ['behaviour deviation above the normal baseline'],
    },
    system_decision: 'ALERT/VERIFY/RESTRICT',
    recommendation: 'ALLOW / VERIFY / BLOCK',
    recommendation_detail: 'Suspicious activity: review the evidence, then allow, verify or block.',
    allowed_actions: ['ALLOW', 'VERIFY', 'BLOCK'],
    user_action: null,
    status: 'pending',
    original_risk: 'MEDIUM',
    original_behaviour_deviation: 34.2,
    verification_risk: null,
    verified_behaviour_deviation: null,
    verification_count: 0,
    verified: false,
    verification: null,
    user_review: { original_risk: 'MEDIUM', verification_count: 0, user_action: null },
    monitoring_state: 'RUNNING',
  }
  return { ...base, ...overrides }
}

const LOW_REPORT = report({
  window_id: 'w-low',
  risk_level: 'LOW',
  detection_status: 'NORMAL',
  risk_score: 21.2,
  initial_risk_score: 20.0,
  malicious_probability: 0.037,
  anomaly_score: 0.006,
  behaviour_deviation: 5.1,
  behaviour_category: 'LOW',
  recommendation: 'CLOSE',
  recommendation_detail: 'Low-risk activity: no user security action is required. Close the report.',
  allowed_actions: ['CLOSE'],
  system_decision: 'ALLOW',
  reasons: ['low combined evidence'],
  decision_trace: {
    initial_risk_score: 20.0,
    behaviour_deviation_score: 5.1,
    behavioural_adjustment: 1.2,
    refined_risk_score: 21.2,
    risk_category: 'LOW',
    decision: 'ALLOW',
    reasons: ['low combined evidence'],
  },
})

const HIGH_REPORT = report({
  window_id: 'w-high',
  risk_level: 'HIGH',
  detection_status: 'KNOWN ATTACK',
  risk_score: 91.3,
  initial_risk_score: 84.0,
  malicious_probability: 0.721,
  anomaly_score: 1.0,
  behaviour_deviation: 76.4,
  behaviour_category: 'HIGH',
  recommendation: 'BLOCK',
  recommendation_detail: 'High-risk activity: blocking is the only user action offered.',
  allowed_actions: ['BLOCK'],
  system_decision: 'BLOCK',
  reasons: ['high malicious probability', 'high anomaly score'],
})

function verifiedReport(overrides = {}) {
  return report({
    window_id: 'w-med',
    risk_level: 'MEDIUM',
    allowed_actions: ['ALLOW', 'VERIFY', 'BLOCK'],
    verification_count: 1,
    verified: true,
    user_action: 'VERIFY',
    status: 'verified',
    verification_risk: 'MEDIUM',
    verified_behaviour_deviation: 34.2,
    verification: {
      count: 1,
      original_risk: 'MEDIUM',
      verification_risk: 'MEDIUM',
      original_behaviour_deviation: 34.2,
      verified_behaviour_deviation: 34.2,
      user_action: 'VERIFY',
      timestamps: { created_at: 1700000060, verified_at: 1700000300, action_at: null },
      decision_trace: { risk_category: 'MEDIUM', decision: 'ALERT/VERIFY/RESTRICT' },
    },
    ...overrides,
  })
}

function actionOk(overrides = {}) {
  const { analysis: analysisOverride, ...rest } = overrides
  const action = rest.action || 'ALLOW'
  const status = rest.status || 'user-approved'
  const analysis = { ...(analysisOverride || report()), user_action: action, status }
  return jsonResponse({
    window_id: analysis.window_id,
    action,
    status,
    message: 'Activity allowed successfully.',
    notice: 'Application-level approval recorded for this window and monitoring continues.',
    risk_level: analysis.risk_level,
    original_risk: analysis.original_risk || 'MEDIUM',
    allowed_actions: analysis.allowed_actions,
    user_action: action,
    verification_count: analysis.verification_count || 0,
    verification: analysis.verification || null,
    analysis,
    monitoring_state: 'RUNNING',
    ...rest,
  })
}

function verifyOk() {
  const analysis = verifiedReport()
  return actionOk({
    action: 'VERIFY',
    status: 'verified',
    message: 'Verification re-analysis complete - updated behaviour report below.',
    notice: 'Verification re-analyses the stored controlled evidence only.',
    analysis,
    user_action: 'VERIFY',
    verification_count: 1,
    verification: analysis.verification,
  })
}

function actionRoutes(overrides = {}) {
  return {
    'GET /api/v1/monitoring/status': jsonResponse({
      state: 'RUNNING',
      events_count: 3,
      results_count: 3,
    }),
    // ACTIVE MONITORING carries the behaviour-report ACTION buttons; the
    // SECURITY HISTORY section only shows preserved BLOCKED records.
    'GET /api/v1/monitoring/active': jsonResponse({ events: EVENTS }),
    'GET /api/v1/monitoring/history': jsonResponse({ events: [] }),
    'GET /api/v1/monitoring/timeline?limit=200': jsonResponse({ entries: [], count: 0, truncated: false, limit: 200 }),
    'GET /api/v1/monitoring/review/w-low': jsonResponse(LOW_REPORT),
    'GET /api/v1/monitoring/review/w-med': jsonResponse(report()),
    'GET /api/v1/monitoring/review/w-high': jsonResponse(HIGH_REPORT),
    'POST /api/v1/monitoring/action': (init) => {
      const body = JSON.parse(init.body)
      return body.action === 'VERIFY' ? verifyOk() : actionOk()
    },
    ...overrides,
  }
}

// Mutable store used by the decision tests: the API routes re-read the store,
// so a user BLOCK updates a row in place (it stays visible in ACTIVE MONITORING
// marked BLOCKED) and ALLOW marks it ALLOWED, exactly like the real backend.
function decisionRoutes() {
  const store = {
    active: [...EVENTS],
    history: [],
  }
  const routes = {
    'GET /api/v1/monitoring/status': jsonResponse({
      state: 'RUNNING',
      events_count: 3,
      results_count: 3,
    }),
    'GET /api/v1/monitoring/active': () => jsonResponse({ events: store.active }),
    'GET /api/v1/monitoring/history': () => jsonResponse({ events: store.history }),
    'GET /api/v1/monitoring/timeline?limit=200': jsonResponse({ entries: [], count: 0, truncated: false, limit: 200 }),
    'GET /api/v1/monitoring/review/w-med': jsonResponse(report()),
    'GET /api/v1/monitoring/review/w-high': jsonResponse(HIGH_REPORT),
    'POST /api/v1/monitoring/action': (init) => {
      const body = JSON.parse(init.body)
      const item = store.active.find((w) => w.window_id === body.window_id)
      if (body.action === 'BLOCK') {
        const blocked = {
          ...item,
          user_review: { list_status: 'BLOCKED', user_action: 'BLOCK' },
        }
        // BLOCK is recorded in place: the row stays in ACTIVE MONITORING and is
        // also listed in history for audit.
        store.active = store.active.map((w) =>
          w.window_id === body.window_id ? blocked : w
        )
        store.history = [...store.history, blocked]
        return jsonResponse({
          window_id: body.window_id,
          action: 'BLOCK',
          status: 'blocked',
          message: 'Activity blocked. The record remains in the active monitoring list.',
          notice:
            'Application-level security enforcement decision recorded for this window; the record stays in ACTIVE MONITORING marked BLOCKED. No OS firewall or network-level blocking was applied.',
          risk_level: 'HIGH',
          allowed_actions: ['BLOCK'],
          user_action: 'BLOCK',
          list_status: 'BLOCKED',
        })
      }
      store.active = store.active.map((w) =>
        w.window_id === body.window_id
          ? { ...w, user_review: { list_status: 'ALLOWED', user_action: 'ALLOW' } }
          : w
      )
      return jsonResponse({
        window_id: body.window_id,
        action: 'ALLOW',
        status: 'user-approved',
        message: 'Activity allowed successfully.',
        notice: 'Application-level approval recorded for this window; monitoring continues.',
        risk_level: 'MEDIUM',
        allowed_actions: ['ALLOW', 'VERIFY', 'BLOCK'],
        user_action: 'ALLOW',
        list_status: 'ALLOWED',
      })
    },
  }
  return { store, routes }
}

async function openReport(label) {
  const trigger = await screen.findByRole('button', { name: label })
  await userEvent.click(trigger)
  return await screen.findByTestId('behaviour-report')
}

describe('Monitoring behaviour report (user decisions)', () => {
  afterEach(() => cleanupFetchMock())

  it('LOW click opens the behaviour report', async () => {
    installFetchMock(actionRoutes())
    render(<Monitoring />)
    const dialog = await openReport('LOW')
    expect(await within(dialog).findByText('Behaviour Analysis Report')).toBeInTheDocument()
    expect(within(dialog).getByText('Risk Summary')).toBeInTheDocument()
    expect(within(dialog).getAllByText('21.2').length).toBeGreaterThan(0)
  })

  it('LOW report shows no security action buttons, only CLOSE', async () => {
    installFetchMock(actionRoutes())
    render(<Monitoring />)
    const dialog = await openReport('LOW')
    expect(await within(dialog).findByRole('button', { name: 'CLOSE' })).toBeInTheDocument()
    expect(within(dialog).queryByRole('button', { name: 'ALLOW' })).toBeNull()
    expect(within(dialog).queryByRole('button', { name: 'VERIFY' })).toBeNull()
    expect(within(dialog).queryByRole('button', { name: 'BLOCK' })).toBeNull()
    // The automatic pipeline decision is never presented as a user decision.
    expect(within(dialog).queryByText('ALLOW')).toBeNull()
  })

  it('LOW CLOSE closes the report locally without calling the action API', async () => {
    const fetchMock = installFetchMock(actionRoutes())
    render(<Monitoring />)
    const dialog = await openReport('LOW')
    const closeButton = await within(dialog).findByRole('button', { name: 'CLOSE' })

    await userEvent.click(closeButton)

    // CLOSE closes the report locally...
    await waitFor(() => expect(screen.queryByTestId('behaviour-report')).toBeNull())
    // ...and is never sent to the backend action API.
    const actionCalls = fetchMock.mock.calls.filter(([input]) => {
      const url = new URL(String(input))
      return url.pathname === '/api/v1/monitoring/action'
    })
    expect(actionCalls).toHaveLength(0)
  })

  it('MEDIUM click opens the behaviour report', async () => {
    installFetchMock(actionRoutes())
    render(<Monitoring />)
    const dialog = await openReport('MEDIUM')
    expect(await within(dialog).findByText('Behaviour Analysis Report')).toBeInTheDocument()
    expect(within(dialog).getByText('Suspicious Indicators')).toBeInTheDocument()
    expect(within(dialog).getByText('Decision Explanation')).toBeInTheDocument()
    expect(
      within(dialog).getByText('behaviour deviation above the normal baseline')
    ).toBeInTheDocument()
  })

  it('MEDIUM report offers ALLOW, VERIFY and BLOCK', async () => {
    installFetchMock(actionRoutes())
    render(<Monitoring />)
    const dialog = await openReport('MEDIUM')
    expect(await within(dialog).findByRole('button', { name: 'ALLOW' })).toBeInTheDocument()
    expect(within(dialog).getByRole('button', { name: 'VERIFY' })).toBeInTheDocument()
    expect(within(dialog).getByRole('button', { name: 'BLOCK' })).toBeInTheDocument()
  })

  it('HIGH review action opens the behaviour report', async () => {
    installFetchMock(actionRoutes())
    render(<Monitoring />)
    const dialog = await openReport('Review · HIGH')
    expect(await within(dialog).findByText('Behaviour Analysis Report')).toBeInTheDocument()
    expect(within(dialog).getAllByText('HIGH').length).toBeGreaterThan(0)
  })

  it('HIGH report offers only BLOCK', async () => {
    installFetchMock(actionRoutes())
    render(<Monitoring />)
    const dialog = await openReport('Review · HIGH')
    expect(await within(dialog).findByRole('button', { name: 'BLOCK' })).toBeInTheDocument()
    expect(within(dialog).queryByRole('button', { name: 'ALLOW' })).toBeNull()
    expect(within(dialog).queryByRole('button', { name: 'VERIFY' })).toBeNull()
    expect(within(dialog).queryByRole('button', { name: 'CLOSE' })).toBeNull()
  })

  it('HIGH recommendation is a review label, not a user BLOCK decision', async () => {
    installFetchMock(actionRoutes())
    render(<Monitoring />)

    // A HIGH window without a user_review shows the recommendation label...
    const reviewButton = await screen.findByRole('button', { name: 'Review · HIGH' })
    const row = reviewButton.closest('tr')
    // ...and not a BLOCKED user-decision badge (no decision was recorded).
    expect(within(row).queryByText('BLOCKED')).toBeNull()
    // The pipeline recommendation does not create a History entry.
    expect(await screen.findByText('No security history')).toBeInTheDocument()
    expect(screen.queryByTestId('history-table')).toBeNull()
  })

  it('MEDIUM VERIFY shows a loading state while re-analysis runs', async () => {
    let resolveAction
    const pending = new Promise((resolve) => {
      resolveAction = resolve
    })
    installFetchMock(
      actionRoutes({
        'POST /api/v1/monitoring/action': () => pending.then(() => verifyOk()),
      })
    )
    render(<Monitoring />)
    const dialog = await openReport('MEDIUM')
    await within(dialog).findByRole('button', { name: 'VERIFY' })

    await userEvent.click(within(dialog).getByRole('button', { name: 'VERIFY' }))

    expect(await within(dialog).findByText(/Re-analysing behaviour evidence/i)).toBeInTheDocument()
    expect(within(dialog).getByRole('button', { name: 'VERIFY' })).toBeDisabled()
    expect(within(dialog).getByRole('button', { name: 'ALLOW' })).toBeDisabled()

    resolveAction()
    await waitFor(() =>
      expect(within(dialog).queryByText(/Re-analysing behaviour evidence/i)).toBeNull()
    )
  })

  it('VERIFY replaces the report with the updated analysis', async () => {
    installFetchMock(actionRoutes())
    render(<Monitoring />)
    const dialog = await openReport('MEDIUM')
    await within(dialog).findByRole('button', { name: 'VERIFY' })

    await userEvent.click(within(dialog).getByRole('button', { name: 'VERIFY' }))

    expect(await within(dialog).findByText(/updated by verification/)).toBeInTheDocument()
    expect(await within(dialog).findByText('Verification analyses')).toBeInTheDocument()
    expect(within(dialog).getByText('1 of 1')).toBeInTheDocument()
    expect(within(dialog).getByText('Verification risk')).toBeInTheDocument()
  })

  it('updated MEDIUM report keeps the three user actions', async () => {
    installFetchMock(actionRoutes())
    render(<Monitoring />)
    const dialog = await openReport('MEDIUM')
    await within(dialog).findByRole('button', { name: 'VERIFY' })

    await userEvent.click(within(dialog).getByRole('button', { name: 'VERIFY' }))

    expect(await within(dialog).findByRole('button', { name: 'ALLOW' })).toBeInTheDocument()
    expect(within(dialog).getByRole('button', { name: 'VERIFY' })).toBeInTheDocument()
    expect(within(dialog).getByRole('button', { name: 'BLOCK' })).toBeInTheDocument()
  })

  it('an updated HIGH report offers only BLOCK', async () => {
    installFetchMock(
      actionRoutes({
        'POST /api/v1/monitoring/action': () =>
          actionOk({
            action: 'VERIFY',
            status: 'verified',
            message: 'Verification re-analysis complete - updated behaviour report below.',
            analysis: verifiedReport({
              risk_level: 'HIGH',
              risk_score: 91.3,
              allowed_actions: ['BLOCK'],
              recommendation: 'BLOCK',
              verification_risk: 'HIGH',
            }),
            risk_level: 'HIGH',
            allowed_actions: ['BLOCK'],
          }),
      })
    )
    render(<Monitoring />)
    const dialog = await openReport('MEDIUM')
    await within(dialog).findByRole('button', { name: 'VERIFY' })

    await userEvent.click(within(dialog).getByRole('button', { name: 'VERIFY' }))

    expect(await within(dialog).findByRole('button', { name: 'BLOCK' })).toBeInTheDocument()
    expect(within(dialog).queryByRole('button', { name: 'ALLOW' })).toBeNull()
    expect(within(dialog).queryByRole('button', { name: 'VERIFY' })).toBeNull()
  })

  it('ALLOW records the decision on the page and closes the report', async () => {
    installFetchMock(actionRoutes())
    render(<Monitoring />)
    const dialog = await openReport('MEDIUM')
    await within(dialog).findByRole('button', { name: 'ALLOW' })

    await userEvent.click(within(dialog).getByRole('button', { name: 'ALLOW' }))

    // ALLOW finalises the decision: the report closes and a page-level
    // status notice records the decision.
    await waitFor(() => expect(screen.queryByTestId('behaviour-report')).toBeNull())
    const notice = await screen.findByTestId('page-notice')
    expect(notice).toHaveTextContent('ALLOW w-med')
    expect(notice).toHaveTextContent('Activity allowed successfully.')
    expect(notice).toHaveTextContent('monitoring continues')
  })

  it('shows a high-risk block notice for a HIGH window', async () => {
    installFetchMock(
      actionRoutes({
        'POST /api/v1/monitoring/action': () =>
          actionOk({
            action: 'BLOCK',
            status: 'blocked',
            message: 'Activity blocked. The record remains in the active monitoring list.',
            notice:
              'Application-level security enforcement decision recorded for this window; the record stays in ACTIVE MONITORING marked BLOCKED. No OS firewall or network-level blocking was applied.',
            analysis: HIGH_REPORT,
            risk_level: 'HIGH',
            allowed_actions: ['BLOCK'],
          }),
      })
    )
    render(<Monitoring />)
    const dialog = await openReport('Review · HIGH')
    await within(dialog).findByRole('button', { name: 'BLOCK' })

    await userEvent.click(within(dialog).getByRole('button', { name: 'BLOCK' }))

    await waitFor(() => expect(screen.queryByTestId('behaviour-report')).toBeNull())
    const notice = await screen.findByTestId('page-notice')
    expect(notice).toHaveTextContent('BLOCK w-high')
    expect(notice).toHaveTextContent('Activity blocked. The record remains in the active monitoring list.')
    expect(notice).toHaveTextContent('OS firewall')
    expect(notice).toHaveTextContent('ACTIVE MONITORING')
  })

  it('HIGH BLOCK keeps the row in Active Monitoring marked BLOCKED', async () => {
    const { routes } = decisionRoutes()
    installFetchMock(routes)
    render(<Monitoring />)
    const dialog = await openReport('Review · HIGH')
    await within(dialog).findByRole('button', { name: 'BLOCK' })

    await userEvent.click(within(dialog).getByRole('button', { name: 'BLOCK' }))
    await waitFor(() => expect(screen.queryByTestId('behaviour-report')).toBeNull())

    // The blocked record stays visible in ACTIVE MONITORING with its original
    // fields preserved, and now clearly shows BLOCKED in the Action column.
    const activeTable = screen.getByTestId('active-table')
    const activeRow = within(activeTable).getByText('w-high').closest('tr')
    await waitFor(() => expect(within(activeRow).getByText('BLOCKED')).toBeInTheDocument())
    expect(within(activeRow).getByText('HIGH')).toBeInTheDocument()
    expect(within(activeRow).getByText('91.3')).toBeInTheDocument()
    expect(within(activeRow).getByText('KNOWN ATTACK')).toBeInTheDocument()
    // The HIGH review recommendation is not offered for an already-blocked row.
    expect(within(activeRow).queryByRole('button', { name: 'Review · HIGH' })).toBeNull()
    // Low / medium items remain active with their action buttons.
    expect(within(activeTable).getByRole('button', { name: 'MEDIUM' })).toBeInTheDocument()

    // The record is also preserved in SECURITY HISTORY for audit.
    const historyTable = screen.getByTestId('history-table')
    const historyRow = within(historyTable).getByText('w-high').closest('tr')
    expect(within(historyRow).getByText('BLOCKED')).toBeInTheDocument()
  })

  it('MEDIUM ALLOW keeps the row visible with an ALLOWED badge', async () => {
    const { routes } = decisionRoutes()
    installFetchMock(routes)
    render(<Monitoring />)
    const dialog = await openReport('MEDIUM')
    await within(dialog).findByRole('button', { name: 'ALLOW' })
    await userEvent.click(within(dialog).getByRole('button', { name: 'ALLOW' }))
    await waitFor(() => expect(screen.queryByTestId('behaviour-report')).toBeNull())

    // ALLOWED items stay in ACTIVE MONITORING and visibly carry the decision.
    const activeTable = screen.getByTestId('active-table')
    const row = within(activeTable).getByText('w-med').closest('tr')
    await waitFor(() => expect(within(row).getByText('ALLOWED')).toBeInTheDocument())
    expect(within(row).queryByRole('button', { name: 'MEDIUM' })).toBeNull()
    // They are NOT moved to SECURITY HISTORY (which stays empty with no table).
    expect(screen.queryByTestId('history-table')).toBeNull()
    expect(screen.getByText('No security history')).toBeInTheDocument()
    expect(await screen.findByTestId('page-notice')).toHaveTextContent(
      'Activity allowed successfully.'
    )
  })

  it('SECURITY HISTORY starts empty until a BLOCK preserves a record', async () => {
    const { routes } = decisionRoutes()
    installFetchMock(routes)
    render(<Monitoring />)
    expect(await screen.findByText('No security history')).toBeInTheDocument()
    // Nothing in history produced by default: only a user BLOCK preserves a window there.
    expect(screen.queryByTestId('history-table')).toBeNull()
  })

  it('disables VERIFY once the single verification has run', async () => {
    installFetchMock(actionRoutes())
    render(<Monitoring />)
    const dialog = await openReport('MEDIUM')
    await within(dialog).findByRole('button', { name: 'VERIFY' })
    expect(within(dialog).getByRole('button', { name: 'VERIFY' })).toBeEnabled()

    await userEvent.click(within(dialog).getByRole('button', { name: 'VERIFY' }))

    await within(dialog).findByText(/updated by verification/)
    // The one verification is done: VERIFY is disabled, ALLOW/BLOCK remain.
    expect(within(dialog).getByRole('button', { name: 'VERIFY' })).toBeDisabled()
    expect(within(dialog).getByRole('button', { name: 'ALLOW' })).toBeEnabled()
    expect(within(dialog).getByRole('button', { name: 'BLOCK' })).toBeEnabled()
  })

  it('handles an API error from the action endpoint', async () => {
    installFetchMock(
      actionRoutes({
        'POST /api/v1/monitoring/action': () =>
          jsonResponse(
            { detail: 'MEDIUM windows do not permit the BLOCK action; permitted actions: CLOSE' },
            400
          ),
      })
    )
    render(<Monitoring />)
    const dialog = await openReport('MEDIUM')
    await within(dialog).findByRole('button', { name: 'BLOCK' })

    await userEvent.click(within(dialog).getByRole('button', { name: 'BLOCK' }))

    const alert = await within(dialog).findByRole('alert')
    expect(alert).toHaveTextContent(
      'MEDIUM windows do not permit the BLOCK action; permitted actions: CLOSE'
    )
    // The report stays usable after a failed action.
    expect(within(dialog).getByRole('button', { name: 'ALLOW' })).toBeEnabled()
  })

  it('handles an API error when the report cannot be loaded', async () => {
    installFetchMock(
      actionRoutes({
        'GET /api/v1/monitoring/review/w-med': jsonResponse(
          { detail: 'window not found: w-med' },
          400
        ),
      })
    )
    render(<Monitoring />)
    const dialog = await openReport('MEDIUM')
    const alert = await within(dialog).findByRole('alert')
    expect(alert).toHaveTextContent('window not found: w-med')
  })

  it('closes the report without changing the decision', async () => {
    installFetchMock(actionRoutes())
    render(<Monitoring />)
    const dialog = await openReport('MEDIUM')
    await within(dialog).findByText('Risk Summary')

    await userEvent.click(within(dialog).getByTitle('Close report'))

    await waitFor(() => expect(screen.queryByTestId('behaviour-report')).toBeNull())
  })

  it('links a monitoring report to the sandbox with the window ID prefilled', async () => {
    installFetchMock(actionRoutes())
    render(<Monitoring />)
    const dialog = await openReport('MEDIUM')
    const link = await within(dialog).findByRole('link', { name: /verify in sandbox/i })
    expect(link).toHaveAttribute('href', '/sandbox?window_id=w-med')
  })
})
