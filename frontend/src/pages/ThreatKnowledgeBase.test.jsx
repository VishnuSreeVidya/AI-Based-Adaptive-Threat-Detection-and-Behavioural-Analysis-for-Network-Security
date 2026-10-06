import React from 'react'
import { describe, it, expect, afterEach, vi } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { ThreatKnowledgeBase } from './ThreatKnowledgeBase'
import {
  installFetchMock,
  jsonResponse,
  cleanupFetchMock,
} from '../test/server'

const routes = (data) => ({
  'GET /api/v1/threats': jsonResponse(data),
})

describe('Threat Knowledge Base page', () => {
  afterEach(() => cleanupFetchMock())

  it('renders the candidate lifecycle concept', async () => {
    installFetchMock(routes({ candidates: [], verified: [] }))
    render(<ThreatKnowledgeBase />)
    expect(await screen.findByText('Candidate Lifecycle')).toBeInTheDocument()
    expect(screen.getByText('VERIFIED_THREAT')).toBeInTheDocument()
    expect(screen.getByText('THREAT_CANDIDATE')).toBeInTheDocument()
  })

  it('shows honest empty states when the API returns no candidates', async () => {
    installFetchMock(routes({ candidates: [], verified: [] }))
    render(<ThreatKnowledgeBase />)
    expect(await screen.findByText('No threat candidates')).toBeInTheDocument()
    expect(await screen.findByText('No verified threats')).toBeInTheDocument()
  })

  it('lists verified threats returned by the API without inventing data', async () => {
    installFetchMock(
      routes({
        candidates: [],
        verified: [
          { threat_id: 'KB-1', name: 'SSH Brute Force', pattern: 'auth/fail', created_at: 1700000000 },
        ],
      })
    )
    render(<ThreatKnowledgeBase />)
    expect(await screen.findByText('SSH Brute Force')).toBeInTheDocument()
    expect(screen.getByText('KB-1')).toBeInTheDocument()
  })

  it('does not expose VERIFY/REJECT/MARK-BENIGN actions that the Phase 11 API does not provide', async () => {
    installFetchMock(routes({ candidates: [], verified: [] }))
    render(<ThreatKnowledgeBase />)
    await screen.findByText('No threat candidates')
    expect(screen.queryByRole('button', { name: /verify/i })).toBeNull()
    expect(screen.queryByRole('button', { name: /reject/i })).toBeNull()
    expect(screen.queryByRole('button', { name: /mark benign/i })).toBeNull()
  })

  it('distinguishes verified threats from model updates', async () => {
    installFetchMock(routes({ candidates: [], verified: [] }))
    render(<ThreatKnowledgeBase />)
    expect(await screen.findByText(/VERIFIED ≠ MODEL UPDATED/)).toBeInTheDocument()
  })

  it('does not auto-verify candidates on page load', async () => {
    const fetchMock = installFetchMock(routes({ candidates: [], verified: [] }))
    render(<ThreatKnowledgeBase />)
    await screen.findByText('No threat candidates')
    const calls = fetchMock.mock.calls
    for (const call of calls) {
      const method = call[1] ? call[1].method : 'GET'
      expect(method).toBe('GET')
    }
  })
})