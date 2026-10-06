import React from 'react'
import { describe, it, expect, afterEach, vi } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { Monitoring } from './Monitoring'
import {
  installFetchMock,
  jsonResponse,
  cleanupFetchMock,
} from '../test/server'

function monitoringRoutes() {
  return {
    'GET /api/v1/monitoring/status': jsonResponse({ state: 'STOPPED', events_count: 0, results_count: 0 }),
    'GET /api/v1/monitoring/events': jsonResponse({ events: [] }),
    'POST /api/v1/monitoring/start': jsonResponse({ state: 'RUNNING' }),
    'POST /api/v1/monitoring/pause': jsonResponse({ state: 'PAUSED' }),
    'POST /api/v1/monitoring/stop': jsonResponse({ state: 'STOPPED' }),
  }
}

describe('Monitoring page', () => {
  afterEach(() => cleanupFetchMock())

  it('renders an empty-state timeline when no events exist', async () => {
    installFetchMock(monitoringRoutes())
    render(<Monitoring />)
    expect(await screen.findByText('No monitoring events')).toBeInTheDocument()
  })

  it('renders the recent-event timeline from the API when events exist', async () => {
    installFetchMock({
      'GET /api/v1/monitoring/status': jsonResponse({ state: 'PAUSED', events_count: 2, results_count: 2 }),
      'GET /api/v1/monitoring/events': jsonResponse({
        events: [
          { timestamp: 1700000000, window_id: 'w1', refined_risk_score: 12, risk_category: 'LOW', decision: 'ALLOW' },
          { timestamp: 1700000060, window_id: 'w2', refined_risk_score: 87, risk_category: 'HIGH', decision: 'BLOCK' },
        ],
      }),
    })
    render(<Monitoring />)
    expect(await screen.findByText('w1')).toBeInTheDocument()
    expect(await screen.findByText('87')).toBeInTheDocument()
    expect(await screen.findByText('BLOCK')).toBeInTheDocument()
  })

  it.each([
    ['START', 'start', 'STOPPED'],
    ['PAUSE', 'pause', 'RUNNING'],
    ['STOP', 'stop', 'RUNNING'],
  ])('calls the correct control API for %s', async (label, action, state) => {
    const fetchMock = installFetchMock({
      'GET /api/v1/monitoring/status': jsonResponse({ state, events_count: 0, results_count: 0 }),
      'GET /api/v1/monitoring/events': jsonResponse({ events: [] }),
      'POST /api/v1/monitoring/start': jsonResponse({ state: 'RUNNING' }),
      'POST /api/v1/monitoring/pause': jsonResponse({ state: 'PAUSED' }),
      'POST /api/v1/monitoring/stop': jsonResponse({ state: 'STOPPED' }),
    })
    render(<Monitoring />)
    const button = await screen.findByRole('button', { name: label })
    await userEvent.click(button)
    await waitFor(() =>
      expect(fetchMock).toHaveBeenCalledWith(
        expect.stringContaining(`/api/v1/monitoring/${action}`),
        expect.objectContaining({ method: 'POST' })
      )
    )
  })

  it('provides a configurable polling interval selector', async () => {
    installFetchMock(monitoringRoutes())
    render(<Monitoring />)
    const select = await screen.findByLabelText(/Poll interval/)
    expect(select).toBeInTheDocument()
    expect(select.options.length).toBeGreaterThanOrEqual(4)
  })

  it('calls the resume control API when paused', async () => {
    const fetchMock = installFetchMock({
      'GET /api/v1/monitoring/status': jsonResponse({ state: 'PAUSED', events_count: 0, results_count: 0 }),
      'GET /api/v1/monitoring/events': jsonResponse({ events: [] }),
      'POST /api/v1/monitoring/resume': jsonResponse({ state: 'RUNNING' }),
    })
    render(<Monitoring />)
    const button = await screen.findByRole('button', { name: 'RESUME' })
    await waitFor(() => expect(button).toBeEnabled())
    await userEvent.click(button)
    await waitFor(() =>
      expect(fetchMock).toHaveBeenCalledWith(
        expect.stringContaining('/api/v1/monitoring/resume'),
        expect.objectContaining({ method: 'POST' })
      )
    )
  })

  it('processes a selected controlled scenario through the process API', async () => {
    const fetchMock = installFetchMock({
      'GET /api/v1/monitoring/status': jsonResponse({ state: 'RUNNING', events_count: 1, results_count: 1 }),
      'GET /api/v1/monitoring/events': jsonResponse({ events: [] }),
      'POST /api/v1/monitoring/process': jsonResponse({
        window_id: 'w-proc',
        malicious_probability: 0.567,
        anomaly_score: 0.259,
        refined_risk_score: 56.88,
        risk_category: 'MEDIUM',
        decision: 'ALERT/VERIFY/RESTRICT',
      }),
    })
    render(<Monitoring />)
    const select = await screen.findByLabelText(/Scenario/)
    await userEvent.selectOptions(select, 'SUSPICIOUS')
    const button = await screen.findByRole('button', { name: 'PROCESS' })
    await waitFor(() => expect(button).toBeEnabled())
    await userEvent.click(button)
    await waitFor(() =>
      expect(fetchMock).toHaveBeenCalledWith(
        expect.stringContaining('/api/v1/monitoring/process'),
        expect.objectContaining({ method: 'POST', body: JSON.stringify({ scenario: 'SUSPICIOUS' }) })
      )
    )
  })

  it('disables the process control while monitoring is stopped', async () => {
    installFetchMock(monitoringRoutes())
    render(<Monitoring />)
    const button = await screen.findByRole('button', { name: 'PROCESS' })
    expect(button).toBeDisabled()
  })

  it('renders malicious probability and anomaly score columns for windows', async () => {
    installFetchMock({
      'GET /api/v1/monitoring/status': jsonResponse({ state: 'RUNNING', events_count: 1, results_count: 1 }),
      'GET /api/v1/monitoring/events': jsonResponse({
        events: [
          {
            timestamp: 1700000000,
            window_id: 'w-mp',
            malicious_probability: 0.037,
            anomaly_score: 0.006,
            refined_risk_score: 21.15,
            risk_category: 'LOW',
            decision: 'ALLOW',
          },
        ],
      }),
    })
    render(<Monitoring />)
    expect(await screen.findByText('0.037')).toBeInTheDocument()
    expect(screen.getByText('0.006')).toBeInTheDocument()
    expect(screen.getByText('MP')).toBeInTheDocument()
    expect(screen.getByText('AN')).toBeInTheDocument()
  })
})