import React from 'react'
import { describe, it, expect, afterEach, vi } from 'vitest'
import { render, screen, waitFor, within } from '@testing-library/react'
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
    'GET /api/v1/monitoring/active': jsonResponse({ events: [] }),
    'GET /api/v1/monitoring/history': jsonResponse({ events: [] }),
    'GET /api/v1/monitoring/timeline?limit=200': jsonResponse({ entries: [], count: 0, truncated: false, limit: 200 }),
    'POST /api/v1/monitoring/start': jsonResponse({ state: 'RUNNING' }),
    'POST /api/v1/monitoring/pause': jsonResponse({ state: 'PAUSED' }),
    'POST /api/v1/monitoring/stop': jsonResponse({ state: 'STOPPED' }),
  }
}

describe('Monitoring page', () => {
  afterEach(() => cleanupFetchMock())

  it('renders empty states for active monitoring and history when no items exist', async () => {
    installFetchMock(monitoringRoutes())
    render(<Monitoring />)
    expect(await screen.findByText('No active monitoring items')).toBeInTheDocument()
    expect(await screen.findByText('No security history')).toBeInTheDocument()
  })

  it('shows a truthful runtime recovery status when the backend confirms restoration', async () => {
    installFetchMock({
      ...monitoringRoutes(),
      'GET /api/v1/monitoring/status': jsonResponse({
        state: 'STOPPED',
        events_count: 2,
        results_count: 2,
        runtime_state: {
          persistence: 'json_snapshot',
          recovery: {
            restored: true,
            status: 'restored',
            windows: 2,
            activities: 1,
            alerts: 1,
            monitoring_state: 'STOPPED',
          },
        },
      }),
    })
    render(<Monitoring />)
    const notice = await screen.findByTestId('runtime-recovery-status')
    expect(notice).toHaveTextContent('Restored from snapshot (2 windows, 1 activities, 1 alerts)')
    expect(notice).toHaveTextContent('Monitoring remains STOPPED')
  })

  it('does not claim a restored state when the backend reports a restore failure', async () => {
    installFetchMock({
      ...monitoringRoutes(),
      'GET /api/v1/monitoring/status': jsonResponse({
        state: 'STOPPED',
        events_count: 0,
        results_count: 0,
        runtime_state: {
          persistence: 'json_snapshot',
          recovery: { restored: false, status: 'error', detail: 'malformed snapshot' },
        },
      }),
    })
    render(<Monitoring />)
    const notice = await screen.findByTestId('runtime-recovery-status')
    expect(notice).toHaveTextContent('Snapshot was not restored')
    expect(notice).not.toHaveTextContent('Restored from snapshot')
  })

  it('renders the active-monitoring table from the API when events exist', async () => {
    installFetchMock({
      'GET /api/v1/monitoring/status': jsonResponse({ state: 'PAUSED', events_count: 2, results_count: 2 }),
      'GET /api/v1/monitoring/active': jsonResponse({
        events: [
          { timestamp: 1700000000, window_id: 'w1', refined_risk_score: 12, risk_category: 'LOW', decision: 'ALLOW' },
          { timestamp: 1700000060, window_id: 'w2', refined_risk_score: 87, risk_category: 'HIGH', decision: 'BLOCK' },
        ],
      }),
      'GET /api/v1/monitoring/history': jsonResponse({ events: [] }),
      'GET /api/v1/monitoring/timeline?limit=200': jsonResponse({ entries: [], count: 0, truncated: false, limit: 200 }),
    })
    render(<Monitoring />)
    expect(await screen.findByText('w1')).toBeInTheDocument()
    expect(await screen.findByText('87')).toBeInTheDocument()
    expect(await screen.findByRole('button', { name: 'Review · HIGH' })).toBeInTheDocument()
  })

  it.each([
    ['START MONITORING', 'start', 'STOPPED'],
    ['PAUSE', 'pause', 'RUNNING'],
    ['STOP MONITORING', 'stop', 'RUNNING'],
  ])('calls the correct control API for %s', async (label, action, state) => {
    const fetchMock = installFetchMock({
      'GET /api/v1/monitoring/status': jsonResponse({ state, events_count: 0, results_count: 0 }),
      'GET /api/v1/monitoring/active': jsonResponse({ events: [] }),
      'GET /api/v1/monitoring/history': jsonResponse({ events: [] }),
      'GET /api/v1/monitoring/timeline?limit=200': jsonResponse({ entries: [], count: 0, truncated: false, limit: 200 }),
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
      'GET /api/v1/monitoring/active': jsonResponse({ events: [] }),
      'GET /api/v1/monitoring/history': jsonResponse({ events: [] }),
      'GET /api/v1/monitoring/timeline?limit=200': jsonResponse({ entries: [], count: 0, truncated: false, limit: 200 }),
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

  it('renders automatic window statuses from the API', async () => {
    installFetchMock({
      'GET /api/v1/monitoring/status': jsonResponse({ state: 'RUNNING', events_count: 2, results_count: 2 }),
      'GET /api/v1/monitoring/active': jsonResponse({
        events: [
          {
            timestamp: 1700000000,
            window_id: 'w-normal',
            refined_risk_score: 21,
            risk_category: 'LOW',
            detection_status: 'NORMAL',
            decision: 'ALLOW',
          },
          {
            timestamp: 1700000060,
            window_id: 'w-attack',
            refined_risk_score: 91,
            risk_category: 'HIGH',
            detection_status: 'KNOWN ATTACK',
            decision: 'BLOCK',
          },
        ],
      }),
      'GET /api/v1/monitoring/history': jsonResponse({ events: [] }),
      'GET /api/v1/monitoring/timeline?limit=200': jsonResponse({ entries: [], count: 0, truncated: false, limit: 200 }),
    })
    render(<Monitoring />)
    expect(await screen.findByText('NORMAL')).toBeInTheDocument()
    expect(await screen.findByText('KNOWN ATTACK')).toBeInTheDocument()
    expect(screen.getByText('Detection')).toBeInTheDocument()
    expect(screen.getByRole('columnheader', { name: 'Risk score' })).toBeInTheDocument()
  })

  it('keeps a BLOCKED record in the active table and shows its status', async () => {
    installFetchMock({
      'GET /api/v1/monitoring/status': jsonResponse({ state: 'RUNNING', events_count: 2, results_count: 2 }),
      'GET /api/v1/monitoring/active': jsonResponse({
        events: [
          {
            timestamp: 1700000000,
            window_id: 'w-blocked',
            refined_risk_score: 91.3,
            anomaly_score: 1.0,
            risk_category: 'HIGH',
            detection_status: 'KNOWN ATTACK',
            decision: 'BLOCK',
            user_review: { list_status: 'BLOCKED', user_action: 'BLOCK' },
          },
          {
            timestamp: 1700000060,
            window_id: 'w-active',
            refined_risk_score: 56.9,
            risk_category: 'MEDIUM',
            detection_status: 'SUSPICIOUS',
            decision: 'ALERT/VERIFY/RESTRICT',
          },
        ],
      }),
      'GET /api/v1/monitoring/history': jsonResponse({ events: [] }),
      'GET /api/v1/monitoring/timeline?limit=200': jsonResponse({ entries: [], count: 0, truncated: false, limit: 200 }),
    })
    render(<Monitoring />)
    const activeTable = await screen.findByTestId('active-table')
    const blockedRow = screen.getByText('w-blocked').closest('tr')
    expect(blockedRow).not.toBeNull()
    // The blocked record remains visible with its original analysis fields and
    // a clear BLOCKED status instead of the HIGH review recommendation button.
    expect(within(blockedRow).getByText('BLOCKED')).toBeInTheDocument()
    expect(within(blockedRow).getByText('KNOWN ATTACK')).toBeInTheDocument()
    expect(within(blockedRow).getByText('91.3')).toBeInTheDocument()
    expect(within(blockedRow).queryByRole('button', { name: 'Review · HIGH' })).toBeNull()
    // Unblocked windows still offer their action.
    expect(within(activeTable).getByRole('button', { name: 'MEDIUM' })).toBeInTheDocument()
  })

  it('renders malicious probability and anomaly score columns for windows', async () => {
    installFetchMock({
      'GET /api/v1/monitoring/status': jsonResponse({ state: 'RUNNING', events_count: 1, results_count: 1 }),
      'GET /api/v1/monitoring/active': jsonResponse({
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
      'GET /api/v1/monitoring/history': jsonResponse({ events: [] }),
      'GET /api/v1/monitoring/timeline?limit=200': jsonResponse({ entries: [], count: 0, truncated: false, limit: 200 }),
    })
    render(<Monitoring />)
    expect(await screen.findByText('0.037')).toBeInTheDocument()
    expect(screen.getByText('0.006')).toBeInTheDocument()
    expect(screen.getByText('Malicious probability')).toBeInTheDocument()
    expect(screen.getByText('Anomaly score')).toBeInTheDocument()
  })

  it('shows the active source and replay provenance from monitoring status', async () => {
    installFetchMock({
      ...monitoringRoutes(),
      'GET /api/v1/monitoring/status': jsonResponse({
        state: 'STOPPED',
        events_count: 2,
        results_count: 2,
        source_type: 'replay',
        source: {
          type: 'replay',
          label: 'replay',
          replay: {
            source_type: 'replay',
            file: 'normal_metadata.json',
            format: 'json',
            event_count: 2,
            total_records: 2,
            truncated: false,
            activity_id: 'ACT-REPLAY-NORMAL_METADATA',
          },
          available_replay_files: ['normal_metadata.json'],
        },
      }),
    })
    render(<Monitoring />)
    const sourceNotice = await screen.findByTestId('monitoring-source-status')
    expect(sourceNotice).toHaveTextContent('Active source: Replay metadata')
    expect(sourceNotice).toHaveTextContent('(replay)')
    const provenance = screen.getByTestId('replay-provenance')
    expect(provenance).toHaveTextContent('normal_metadata.json')
    expect(provenance).toHaveTextContent('2 events')
    expect(provenance).toHaveTextContent('json')
    expect(provenance).toHaveTextContent('ACT-REPLAY-NORMAL_METADATA')
    expect(screen.getByLabelText(/Monitoring source/)).toHaveValue('replay')
  })

  it('selects the replay metadata source while stopped', async () => {
    const fetchMock = installFetchMock({
      ...monitoringRoutes(),
      'POST /api/v1/monitoring/source': jsonResponse({
        source_type: 'replay',
        source: {
          type: 'replay',
          label: 'replay',
          replay: { file: 'normal_metadata.json', format: 'json', event_count: 2 },
          available_replay_files: ['normal_metadata.json'],
        },
      }),
    })
    render(<Monitoring />)
    const sourceSelect = await screen.findByLabelText(/Monitoring source/)
    await waitFor(() => expect(sourceSelect).toBeEnabled())
    await userEvent.selectOptions(sourceSelect, 'replay')
    await userEvent.click(screen.getByRole('button', { name: 'Apply source' }))

    await waitFor(() =>
      expect(fetchMock).toHaveBeenCalledWith(
        expect.stringContaining('/api/v1/monitoring/source'),
        expect.objectContaining({ method: 'POST' })
      )
    )
    const call = fetchMock.mock.calls.find((c) => String(c[0]).includes('/api/v1/monitoring/source'))
    expect(JSON.parse(call[1].body)).toEqual({
      source_type: 'replay',
      replay_file: 'normal_metadata.json',
    })
  })
})