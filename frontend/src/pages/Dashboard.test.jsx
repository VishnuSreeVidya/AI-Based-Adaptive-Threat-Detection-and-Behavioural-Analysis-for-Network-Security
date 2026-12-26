import React from 'react'
import { describe, it, expect, afterEach } from 'vitest'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { Dashboard } from './Dashboard'
import {
  installFetchMock,
  jsonResponse,
  cleanupFetchMock,
} from '../test/server'

function dashboardRoutes() {
  return {
    'GET /api/v1/monitoring/status': jsonResponse({ state: 'RUNNING', events_count: 3, results_count: 2 }),
    'GET /api/v1/monitoring/alerts': jsonResponse({ alerts: [] }),
    'GET /api/v1/monitoring/events': jsonResponse({
      events: [
        { timestamp: 1, window_id: 'w1', refined_risk_score: 12, risk_category: 'LOW', decision: 'ALLOW' },
        { timestamp: 2, window_id: 'w2', refined_risk_score: 87, risk_category: 'HIGH', decision: 'BLOCK' },
      ],
    }),
    'GET /health': jsonResponse({ status: 'ok' }),
    'POST /api/v1/risk/evaluate': jsonResponse({
      initial_risk_score: 62,
      behaviour_deviation_score: 72,
      behavioural_adjustment: 21.5,
      refined_risk_score: 83.5,
      risk_category: 'HIGH',
      decision: 'BLOCK',
    }),
  }
}

function monitoringReport(overrides = {}) {
  return {
    window_id: 'w2',
    timestamp: 2,
    detection_status: 'SUSPICIOUS',
    risk_level: 'MEDIUM',
    risk_score: 56,
    source_scenario: 'Suspicious process activity',
    activity_id: 'activity-2',
    behaviour_deviation_score: 68,
    reasons: ['Unusual process activity'],
    baseline_comparison: [
      { feature: 'bytes_sent', baseline_mean: 12, current_value: 54, absolute_difference: 42 },
    ],
    recommendation: 'VERIFY',
    recommendation_detail: 'Review the monitored activity.',
    allowed_actions: ['ALLOW', 'VERIFY', 'BLOCK'],
    list_status: 'ACTIVE',
    verification_count: 0,
    ...overrides,
  }
}

function dashboardReviewRoutes(report = monitoringReport()) {
  const routes = dashboardRoutes()
  const events = [
    { timestamp: 1, window_id: 'w1', detection_status: 'NORMAL', refined_risk_score: 10, risk_category: 'LOW' },
    { timestamp: 2, window_id: 'w2', detection_status: 'SUSPICIOUS', refined_risk_score: 56, risk_category: 'MEDIUM' },
    { timestamp: 3, window_id: 'w3', detection_status: 'ANOMALOUS', refined_risk_score: 82, risk_category: 'HIGH' },
  ]
  routes['GET /api/v1/monitoring/status'] = () => jsonResponse({ state: 'RUNNING', events_count: 3, results_count: 2 })
  routes['GET /api/v1/monitoring/events'] = () => jsonResponse({ events })
  routes['GET /api/v1/monitoring/alerts'] = () => jsonResponse({ alerts: [] })
  routes['GET /api/v1/monitoring/review/w2'] = () => jsonResponse(report)
  routes['POST /api/v1/monitoring/action'] = (init) => {
    const request = JSON.parse(init.body)
    const listStatus = { ALLOW: 'ALLOWED', VERIFY: 'VERIFIED', BLOCK: 'BLOCKED' }[request.action]
    return jsonResponse({
      window_id: request.window_id,
      action: request.action,
      message: `${request.action} action recorded.`,
      notice: 'Monitoring review updated.',
      list_status: listStatus,
      analysis: monitoringReport({
        ...report,
        list_status: listStatus,
        user_action: request.action,
        verification_count: request.action === 'VERIFY' ? 1 : 0,
      }),
    })
  }
  return routes
}

describe('Dashboard page', () => {
  afterEach(() => cleanupFetchMock())

  it('renders live summary cards from the API (current risk, decision, monitoring)', async () => {
    installFetchMock(dashboardRoutes())
    render(<Dashboard />)
    expect(await screen.findByText('87')).toBeInTheDocument()
    expect(await screen.findByText('BLOCK')).toBeInTheDocument()
    expect((await screen.findAllByText('RUNNING')).length).toBeGreaterThanOrEqual(1)
    expect(await screen.findByText('3 events · 2 results')).toBeInTheDocument()
  })

  it('reports "No analysis available" when the API has no windows (no hardcoded values)', async () => {
    installFetchMock({
      'GET /api/v1/monitoring/status': jsonResponse({ state: 'STOPPED', events_count: 0, results_count: 0 }),
      'GET /api/v1/monitoring/events': jsonResponse({ events: [] }),
      'GET /health': jsonResponse({ status: 'ok' }),
    })
    render(<Dashboard />)
    await waitFor(() => {
      expect(screen.getAllByText('No analysis available').length).toBeGreaterThanOrEqual(3)
    })
  })

  it('does not render the Adaptive Risk Evaluation section and does not call the risk endpoint', async () => {
    const fetchMock = installFetchMock(dashboardRoutes())
    render(<Dashboard />)
    expect(await screen.findByText('87')).toBeInTheDocument()
    expect(screen.queryByText('Adaptive Risk Evaluation')).toBeNull()
    expect(screen.queryByRole('button', { name: 'Evaluate Adaptive Risk' })).toBeNull()
    expect(
      fetchMock.mock.calls.some(([input]) =>
        new URL(String(input)).pathname === '/api/v1/risk/evaluate'
      )
    ).toBe(false)
  })

  it('renders long decision labels with wrapping support and without changing the value', async () => {
    const routes = dashboardRoutes()
    routes['GET /api/v1/monitoring/events'] = jsonResponse({
      events: [
        {
          timestamp: 1,
          window_id: 'w1',
          detection_status: 'SUSPICIOUS',
          refined_risk_score: 56,
          risk_category: 'MEDIUM',
          decision: 'ALERT/VERIFY/RESTRICT',
        },
      ],
    })
    installFetchMock(routes)
    render(<Dashboard />)

    const decisionValue = await screen.findByText('ALERT / VERIFY / RESTRICT')
    expect(decisionValue).toBeInTheDocument()
    expect(decisionValue.closest('.summary__value').className).toContain('summary__value--long')
    expect(screen.getByText('Security Decision')).toBeInTheDocument()
    expect(screen.getByText('Based on the latest monitoring window')).toBeInTheDocument()
  })

  it('applies compact styling to an exact 12-character category value and keeps the full text', async () => {
    const routes = dashboardRoutes()
    routes['GET /api/v1/monitoring/events'] = jsonResponse({
      events: [
        {
          timestamp: 1,
          window_id: 'w1',
          detection_status: 'KNOWN ATTACK',
          refined_risk_score: 92,
          risk_category: 'HIGH',
          decision: 'BLOCK',
        },
      ],
    })
    installFetchMock(routes)
    render(<Dashboard />)

    const categoryValue = await screen.findByText('KNOWN ATTACK', { selector: '.summary__value-text' })
    expect(categoryValue.textContent).toBe('KNOWN ATTACK')
    expect(categoryValue.closest('.summary__value').className).toContain('summary__value--long')
    expect(screen.getByText('Detection category from latest analysis')).toBeInTheDocument()
  })

  it('surfaces the API unavailable state instead of crashing', async () => {
    installFetchMock({})
    render(<Dashboard />)
    expect((await screen.findAllByRole('alert')).length).toBeGreaterThan(0)
  })

  it('opens the selected alert using its monitoring window ID and displays the report', async () => {
    const fetchMock = installFetchMock(dashboardReviewRoutes(monitoringReport({
      risk_level: 'HIGH',
      risk_score: 92,
      allowed_actions: ['BLOCK'],
    })))
    render(<Dashboard />)

    await userEvent.click(await screen.findByRole('button', { name: 'View Details for window w2' }))

    const dialog = await screen.findByRole('dialog', { name: 'Security alert details' })
    expect(await within(dialog).findByText('Suspicious process activity')).toBeInTheDocument()
    expect(within(dialog).getByText('w2', { exact: true })).toBeInTheDocument()
    expect(within(dialog).getByText('92')).toBeInTheDocument()
    expect(within(dialog).getByText('Unusual process activity')).toBeInTheDocument()
    expect(within(dialog).getByText('VERIFY')).toBeInTheDocument()
    expect(within(dialog).getByRole('button', { name: 'BLOCK' })).toBeInTheDocument()
    expect(within(dialog).queryByRole('button', { name: 'ALLOW' })).toBeNull()
    expect(within(dialog).queryByRole('button', { name: 'VERIFY' })).toBeNull()
    await waitFor(() => {
      expect(fetchMock).toHaveBeenCalledWith(
        expect.stringContaining('/api/v1/monitoring/review/w2'),
        expect.objectContaining({ method: 'GET' })
      )
    })
  })

  it.each(['ALLOW', 'VERIFY', 'BLOCK'])('submits the supported %s action and refreshes dashboard data', async (action) => {
    const fetchMock = installFetchMock(dashboardReviewRoutes())
    render(<Dashboard />)

    await userEvent.click(await screen.findByRole('button', { name: 'View Details for window w2' }))
    const dialog = await screen.findByRole('dialog', { name: 'Security alert details' })
    await userEvent.click(await within(dialog).findByRole('button', { name: action }))

    await waitFor(() => {
      const actionCall = fetchMock.mock.calls.find(([input, init]) => {
        return new URL(String(input)).pathname === '/api/v1/monitoring/action' && init.method === 'POST'
      })
      expect(actionCall).toBeDefined()
      expect(JSON.parse(actionCall[1].body)).toEqual({ window_id: 'w2', action })
    })

    if (action === 'VERIFY') {
      expect(await within(dialog).findByText('Monitoring updated.')).toBeInTheDocument()
    } else {
      expect(await screen.findByText(`${action} action recorded.`)).toBeInTheDocument()
      expect(screen.queryByRole('dialog', { name: 'Security alert details' })).toBeNull()
    }

    await waitFor(() => {
      for (const endpoint of ['/api/v1/monitoring/status', '/api/v1/monitoring/events', '/api/v1/monitoring/alerts']) {
        const requests = fetchMock.mock.calls.filter(([input, init]) => (
          new URL(String(input)).pathname === endpoint && (!init.method || init.method === 'GET')
        ))
        expect(requests.length).toBeGreaterThan(1)
      }
    })
    expect(fetchMock.mock.calls.some(([input]) => new URL(String(input)).pathname.startsWith('/api/v1/threats'))).toBe(false)
  })

  it('shows loading state while the selected monitoring report is being fetched', async () => {
    let resolveReport
    const pendingReport = new Promise((resolve) => { resolveReport = resolve })
    const routes = dashboardReviewRoutes()
    routes['GET /api/v1/monitoring/review/w2'] = () => pendingReport.then(() => jsonResponse(monitoringReport()))
    installFetchMock(routes)
    render(<Dashboard />)

    await userEvent.click(await screen.findByRole('button', { name: 'View Details for window w2' }))
    const dialog = await screen.findByRole('dialog', { name: 'Security alert details' })
    expect(within(dialog).getByText('Loading alert evidence...')).toBeInTheDocument()

    resolveReport()
    expect(await within(dialog).findByText('Suspicious process activity')).toBeInTheDocument()
  })

  it('shows a monitoring action error without closing the alert or reporting success', async () => {
    const routes = dashboardReviewRoutes()
    routes['POST /api/v1/monitoring/action'] = () => jsonResponse({ detail: 'Action unavailable' }, 503)
    installFetchMock(routes)
    render(<Dashboard />)

    await userEvent.click(await screen.findByRole('button', { name: 'View Details for window w2' }))
    const dialog = await screen.findByRole('dialog', { name: 'Security alert details' })
    await userEvent.click(await within(dialog).findByRole('button', { name: 'BLOCK' }))

    expect(await within(dialog).findByRole('alert')).toBeInTheDocument()
    expect(within(dialog).getByRole('button', { name: 'CLOSE' })).toBeInTheDocument()
    expect(screen.queryByText('BLOCK action recorded.')).toBeNull()
  })

  it('shows action loading and retries a failed action with the same window and action', async () => {
    let resolveFirstAttempt
    let attempts = 0
    const firstAttempt = new Promise((resolve) => { resolveFirstAttempt = resolve })
    const routes = dashboardReviewRoutes()
    routes['POST /api/v1/monitoring/action'] = () => {
      attempts += 1
      if (attempts === 1) return firstAttempt
      return jsonResponse({
        window_id: 'w2',
        action: 'BLOCK',
        message: 'BLOCK action recorded.',
        list_status: 'BLOCKED',
        analysis: monitoringReport({ list_status: 'BLOCKED', user_action: 'BLOCK' }),
      })
    }
    const fetchMock = installFetchMock(routes)
    render(<Dashboard />)

    await userEvent.click(await screen.findByRole('button', { name: 'View Details for window w2' }))
    const dialog = await screen.findByRole('dialog', { name: 'Security alert details' })
    await userEvent.click(await within(dialog).findByRole('button', { name: 'BLOCK' }))

    expect(await within(dialog).findByText('Submitting BLOCK action...')).toBeInTheDocument()
    expect(within(dialog).getByRole('button', { name: 'BLOCK...' })).toBeDisabled()
    resolveFirstAttempt(jsonResponse({ detail: 'Temporary failure' }, 503))

    await userEvent.click(await within(dialog).findByRole('button', { name: 'Retry' }))
    expect(await screen.findByText('BLOCK action recorded.')).toBeInTheDocument()
    expect(attempts).toBe(2)
    const actionCalls = fetchMock.mock.calls.filter(([input, init]) => (
      new URL(String(input)).pathname === '/api/v1/monitoring/action' && init.method === 'POST'
    ))
    expect(actionCalls).toHaveLength(2)
    expect(actionCalls.map(([, init]) => JSON.parse(init.body))).toEqual([
      { window_id: 'w2', action: 'BLOCK' },
      { window_id: 'w2', action: 'BLOCK' },
    ])
  })
})