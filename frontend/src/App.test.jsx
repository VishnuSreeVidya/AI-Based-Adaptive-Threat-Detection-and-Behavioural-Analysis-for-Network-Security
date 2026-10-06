import React from 'react'
import { describe, it, expect, afterEach } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import { AppRoutes } from './App'
import {
  installFetchMock,
  jsonResponse,
  cleanupFetchMock,
} from './test/server'

function defaultRoutes() {
  return {
    'GET /health': jsonResponse({ status: 'ok' }),
    'GET /api/v1/monitoring/status': jsonResponse({ state: 'STOPPED', events_count: 0, results_count: 0 }),
    'GET /api/v1/monitoring/events': jsonResponse({ events: [] }),
    'GET /api/v1/threats': jsonResponse({ candidates: [], verified: [{ threat_id: 'KB-1', name: 'Botnet C2', pattern: 'c2/beacon', created_at: 0 }] }),
  }
}

function renderApp(initialEntry = '/') {
  return render(
    <MemoryRouter initialEntries={[initialEntry]}>
      <AppRoutes />
    </MemoryRouter>
  )
}

describe('application shell', () => {
  afterEach(() => cleanupFetchMock())

  it('renders the dashboard home', async () => {
    installFetchMock(defaultRoutes())
    renderApp('/')
    expect(await screen.findByRole('heading', { name: 'Security Dashboard' })).toBeInTheDocument()
  })

  it('shows the API connection status in the header', async () => {
    installFetchMock(defaultRoutes())
    renderApp('/')
    expect(await screen.findByText('API connected')).toBeInTheDocument()
    expect(await screen.findByText(/Monitoring Stopped/)).toBeInTheDocument()
  })

  it('navigates between pages via the sidebar', async () => {
    installFetchMock(defaultRoutes())
    renderApp('/')
    await userEvent.click(await screen.findByText('Continuous Monitoring'))
    expect(await screen.findByRole('heading', { name: 'Continuous Monitoring' })).toBeInTheDocument()
  })

  it('shows an honest "No analysis available" state when no monitoring events exist (no fabricated data)', async () => {
    installFetchMock(defaultRoutes())
    renderApp('/')
    expect((await screen.findAllByText('No analysis available')).length).toBeGreaterThanOrEqual(2)
  })

  it('renders the threat knowledge base read from the API', async () => {
    installFetchMock(defaultRoutes())
    renderApp('/threat-knowledge-base')
    expect(await screen.findByRole('heading', { name: 'Threat Knowledge Base' })).toBeInTheDocument()
    expect(await screen.findByText('Botnet C2')).toBeInTheDocument()
    expect(await screen.findByText('No threat candidates')).toBeInTheDocument()
  })
})