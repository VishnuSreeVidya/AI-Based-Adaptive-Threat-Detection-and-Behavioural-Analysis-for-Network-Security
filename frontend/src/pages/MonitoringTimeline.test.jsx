import React from 'react'
import { describe, it, expect, afterEach } from 'vitest'
import { render, screen, within } from '@testing-library/react'
import { Monitoring } from './Monitoring'
import { installFetchMock, jsonResponse, cleanupFetchMock } from '../test/server'

/** One WINDOW timeline entry, as returned by GET /monitoring/timeline. */
function windowEntry(overrides = {}) {
  return {
    entry_type: 'WINDOW',
    timestamp: 1700000000,
    window_id: 'w-1',
    alert_id: null,
    scenario: 'NORMAL',
    activity_id: 'ACT-1',
    severity: 'LOW',
    risk_score: 21.2,
    detection_status: 'NORMAL',
    user_action: null,
    list_status: 'ACTIVE',
    ...overrides,
  }
}

/** One ALERT timeline entry, as returned by GET /monitoring/timeline. */
function alertEntry(overrides = {}) {
  return {
    entry_type: 'ALERT',
    timestamp: 1700000060,
    window_id: 'w-2',
    alert_id: 'alert-1',
    scenario: null,
    activity_id: 'ACT-1',
    severity: 'MEDIUM',
    risk_score: 56.9,
    detection_status: 'SUSPICIOUS',
    user_action: null,
    list_status: 'ACTIVE',
    ...overrides,
  }
}

function routeMap({ entries = [], count = entries.length, truncated = false } = {}) {
  return {
    'GET /api/v1/monitoring/status': jsonResponse({ state: 'STOPPED', events_count: 0, results_count: 0 }),
    'GET /api/v1/monitoring/active': jsonResponse({ events: [] }),
    'GET /api/v1/monitoring/history': jsonResponse({ events: [] }),
    'GET /api/v1/monitoring/alerts': jsonResponse({ alerts: [] }),
    'GET /api/v1/monitoring/activities': jsonResponse({ activities: [] }),
    'GET /api/v1/monitoring/timeline?limit=200': jsonResponse({ entries, count, truncated, limit: 200 }),
  }
}

describe('Incident Timeline', () => {
  afterEach(() => cleanupFetchMock())

  it('renders window and alert entries in the order returned by the API', async () => {
    installFetchMock(routeMap({ entries: [windowEntry(), alertEntry()] }))
    render(<Monitoring />)

    const table = await screen.findByTestId('timeline-table')
    const rows = within(table).getAllByRole('row')
    // One header row + two entry rows.
    expect(rows).toHaveLength(3)

    const first = within(rows[1])
    expect(first.getByText('w-1')).toBeInTheDocument()
    expect(first.getByText('WINDOW')).toBeInTheDocument()
    expect(first.getByText('NORMAL')).toBeInTheDocument()
    expect(first.getByText('21.2')).toBeInTheDocument()

    const second = within(rows[2])
    expect(second.getByText('w-2')).toBeInTheDocument()
    expect(second.getByText('alert-1')).toBeInTheDocument()
    expect(second.getByText('ALERT')).toBeInTheDocument()
    expect(second.getByText('SUSPICIOUS')).toBeInTheDocument()
    expect(second.getByText('56.9')).toBeInTheDocument()
  })

  it('shows an empty state when the timeline has no entries', async () => {
    installFetchMock(routeMap({ entries: [] }))
    render(<Monitoring />)

    expect(await screen.findByText('No timeline entries')).toBeInTheDocument()
    expect(screen.queryByTestId('timeline-table')).toBeNull()
  })

  it('reports truncation in the card subtitle and notice', async () => {
    installFetchMock(
      routeMap({ entries: [windowEntry(), alertEntry()], count: 2, truncated: true })
    )
    render(<Monitoring />)

    await screen.findByTestId('timeline-table')
    expect(screen.getByText(/most recent shown/i)).toBeInTheDocument()
    expect(screen.getByText(/older entries are omitted/i)).toBeInTheDocument()
  })
})
