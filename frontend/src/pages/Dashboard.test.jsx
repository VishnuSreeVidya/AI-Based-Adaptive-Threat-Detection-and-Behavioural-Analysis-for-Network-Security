import React from 'react'
import { describe, it, expect, afterEach, vi } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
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

  it('runs the risk evaluation through the real endpoint and renders the decision trace', async () => {
    const fetchMock = installFetchMock(dashboardRoutes())
    render(<Dashboard />)
    await userEvent.click(await screen.findByRole('button', { name: 'Evaluate Adaptive Risk' }))
    await waitFor(() =>
      expect(fetchMock).toHaveBeenCalledWith(
        expect.stringContaining('/api/v1/risk/evaluate'),
        expect.objectContaining({ method: 'POST' })
      )
    )
    expect(await screen.findByText('Initial Risk')).toBeInTheDocument()
    expect(screen.getAllByText('83.5').length).toBeGreaterThanOrEqual(1)
  })

  it('surfaces the API unavailable state instead of crashing', async () => {
    installFetchMock({})
    render(<Dashboard />)
    expect(await screen.findByRole('alert')).toBeInTheDocument()
  })
})