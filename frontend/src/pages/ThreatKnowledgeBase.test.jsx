import React from 'react'
import { describe, it, expect, afterEach, vi } from 'vitest'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { ThreatKnowledgeBase } from './ThreatKnowledgeBase'
import {
  installFetchMock,
  jsonResponse,
  cleanupFetchMock,
} from '../test/server'

function learningData(overrides = {}) {
  return {
    schema_version: 1,
    updated_at: null,
    latest_version: 0,
    retraining_performed: false,
    approval_count: 0,
    approved_candidate_ids: [],
    approvals: [],
    extension_files: [],
    ...overrides,
  }
}

function routes(data, { reviewHandler, learning, learningHandler } = {}) {
  return {
    'GET /api/v1/threats': jsonResponse(data),
    'GET /api/v1/threats/learning': learningHandler || jsonResponse(learning || learningData()),
    'POST /api/v1/threats/': reviewHandler || jsonResponse({ ok: true }),
  }
}

function candidate(overrides = {}) {
  return {
    candidate_id: 'window:w-1',
    status: 'ANOMALY',
    source: 'monitoring_window',
    timestamp: 1700000000,
    ...overrides,
  }
}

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
          { threat_id: 'KB-1', name: 'SSH Brute Force', status: 'VERIFIED_THREAT', created_at: 1700000000 },
        ],
      })
    )
    render(<ThreatKnowledgeBase />)
    expect(await screen.findByText('SSH Brute Force')).toBeInTheDocument()
    expect(screen.getByText('KB-1')).toBeInTheDocument()
  })

  it('shows review controls for eligible candidates and hides them for finalized candidates', async () => {
    installFetchMock(
      routes({
        candidates: [
          candidate({ candidate_id: 'window:w-open', status: 'ANOMALY' }),
          candidate({ candidate_id: 'window:w-final', status: 'VERIFIED_THREAT' }),
        ],
        verified: [],
      })
    )
    render(<ThreatKnowledgeBase />)
    expect(await screen.findByText('window:w-open')).toBeInTheDocument()

    const row = screen.getByText('window:w-open').closest('tr')
    expect(within(row).getByLabelText('Action')).toBeInTheDocument()
    expect(within(row).getByLabelText('Reason (required)')).toBeInTheDocument()
    expect(within(row).getByRole('button', { name: /submit review/i })).toBeInTheDocument()

    const finalizedRow = screen.getByText('window:w-final').closest('tr')
    expect(within(finalizedRow).getByText(/Finalized \(VERIFIED_THREAT\)/i)).toBeInTheDocument()
    expect(within(finalizedRow).queryByRole('button', { name: /submit review/i })).toBeNull()
  })

  it('sends the correct payload for UNDER_REVIEW (no confirmation step)', async () => {
    let reviewCall = null
    const fetchMock = installFetchMock(
      routes(
        { candidates: [candidate({ candidate_id: 'window:w-1', status: 'ANOMALY' })], verified: [] },
        {
          reviewHandler: async (url, init) => {
            reviewCall = { url, body: JSON.parse(init.body) }
            return jsonResponse({
              candidate: { candidate_id: 'window:w-1', status: 'UNDER_REVIEW' },
              review: { action: 'UNDER_REVIEW', new_status: 'UNDER_REVIEW' },
            })
          },
        }
      )
    )
    // after refresh return updated state
    const original = fetchMock.getMockImplementation()
    fetchMock.mockImplementation(async (url, init = {}) => {
      const u = String(url)
      if (u.includes('/review') && init.method === 'POST') {
        reviewCall = { url: u, body: JSON.parse(init.body) }
        // subsequent GET returns updated status
        fetchMock.mockImplementation(async (url2, init2 = {}) => {
          const u2 = String(url2)
          if (u2.includes('/review') && (init2.method || 'GET') === 'POST') {
            return jsonResponse({ candidate: { candidate_id: 'window:w-1', status: 'UNDER_REVIEW' }, review: { action: 'UNDER_REVIEW', new_status: 'UNDER_REVIEW' } })
          }
          return jsonResponse({ candidates: [candidate({ candidate_id: 'window:w-1', status: 'UNDER_REVIEW' })], verified: [] })
        })
        return jsonResponse({ candidate: { candidate_id: 'window:w-1', status: 'UNDER_REVIEW' }, review: { action: 'UNDER_REVIEW', new_status: 'UNDER_REVIEW' } })
      }
      return original(url, init)
    })

    render(<ThreatKnowledgeBase />)
    const row = (await screen.findByText('window:w-1')).closest('tr')
    await userEvent.selectOptions(within(row).getByLabelText('Action'), 'UNDER_REVIEW')
    await userEvent.type(within(row).getByLabelText('Reason (required)'), 'analyst reviewing')
    await userEvent.click(within(row).getByRole('button', { name: /submit review/i }))

    await waitFor(() => expect(reviewCall).not.toBeNull())
    expect(reviewCall.url).toContain('/api/v1/threats/window%3Aw-1/review')
    expect(reviewCall.body).toEqual({
      action: 'UNDER_REVIEW',
      reason: 'analyst reviewing',
      actor: 'dashboard-user',
    })
    expect(await screen.findByText(/updated to UNDER_REVIEW/i)).toBeInTheDocument()
  })

  it.each([
    ['VERIFIED_THREAT', 'confirmed threat'],
    ['REJECTED', 'false positive'],
    ['BENIGN', 'known safe activity'],
  ])('sends correct payload for %s after confirmation', async (action, reason) => {
    let reviewCall = null
    const fetchMock = installFetchMock(routes({ candidates: [candidate({ candidate_id: 'window:w-9', status: 'ANOMALY' })], verified: [] }))
    fetchMock.mockImplementation(async (url, init = {}) => {
      const u = String(url)
      if (u.includes('/review') && init.method === 'POST') {
        reviewCall = { url: u, body: JSON.parse(init.body) }
        return jsonResponse({
          candidate: { candidate_id: 'window:w-9', status: action },
          review: { action, new_status: action },
        })
      }
      if (reviewCall) {
        return jsonResponse({ candidates: [candidate({ candidate_id: 'window:w-9', status: action })], verified: action === 'VERIFIED_THREAT' ? [{ candidate_id: 'window:w-9', status: 'VERIFIED_THREAT' }] : [] })
      }
      return jsonResponse({ candidates: [candidate({ candidate_id: 'window:w-9', status: 'ANOMALY' })], verified: [] })
    })

    render(<ThreatKnowledgeBase />)
    const row = (await screen.findByText('window:w-9')).closest('tr')
    await userEvent.selectOptions(within(row).getByLabelText('Action'), action)
    await userEvent.type(within(row).getByLabelText('Reason (required)'), reason)
    await userEvent.click(within(row).getByRole('button', { name: /submit review/i }))

    // Confirmation step shown
    expect(await screen.findByRole('button', { name: /confirm review/i })).toBeInTheDocument()
    expect(screen.getByText(/This is an explicit human review action/i)).toBeInTheDocument()
    expect(reviewCall).toBeNull()

    await userEvent.click(screen.getByRole('button', { name: /confirm review/i }))

    await waitFor(() => expect(reviewCall).not.toBeNull())
    expect(reviewCall.body.action).toBe(action)
    expect(reviewCall.body.reason).toBe(reason)
    expect(reviewCall.body.actor).toBe('dashboard-user')
  })

  it('prevents empty/whitespace reason submission', async () => {
    const fetchMock = installFetchMock(routes({ candidates: [candidate()], verified: [] }))
    render(<ThreatKnowledgeBase />)
    const row = (await screen.findByText('window:w-1')).closest('tr')

    const submit = within(row).getByRole('button', { name: /submit review/i })
    expect(submit).toBeDisabled()

    await userEvent.type(within(row).getByLabelText('Reason (required)'), '   ')
    expect(within(row).getByRole('button', { name: /submit review/i })).toBeDisabled()

    // No POST calls made.
    const postCalls = fetchMock.mock.calls.filter((c) => (c[1]?.method || 'GET') === 'POST')
    expect(postCalls).toHaveLength(0)
  })

  it('shows API error and preserves existing data on failure', async () => {
    const fetchMock = installFetchMock(routes({ candidates: [candidate({ candidate_id: 'window:w-err' })], verified: [] }))
    fetchMock.mockImplementation(async (url, init = {}) => {
      const u = String(url)
      if (u.includes('/review') && init.method === 'POST') {
        return jsonResponse({ detail: 'review failed' }, 500)
      }
      return jsonResponse({ candidates: [candidate({ candidate_id: 'window:w-err' })], verified: [] })
    })

    render(<ThreatKnowledgeBase />)
    const row = (await screen.findByText('window:w-err')).closest('tr')
    await userEvent.type(within(row).getByLabelText('Reason (required)'), 'reason')
    await userEvent.click(within(row).getByRole('button', { name: /submit review/i }))

    expect(await screen.findByRole('alert')).toHaveTextContent('review failed')
    // Existing data still visible.
    expect(screen.getByText('window:w-err')).toBeInTheDocument()
  })

  it('prevents duplicate submissions while a review request is pending', async () => {
    let resolvePost
    const postPromise = new Promise((resolve) => { resolvePost = resolve })
    let postCount = 0
    const fetchMock = installFetchMock(routes({ candidates: [candidate({ candidate_id: 'window:w-p' })], verified: [] }))
    fetchMock.mockImplementation(async (url, init = {}) => {
      const u = String(url)
      if (u.includes('/review') && init.method === 'POST') {
        postCount += 1
        await postPromise
        return jsonResponse({ candidate: { candidate_id: 'window:w-p', status: 'UNDER_REVIEW' }, review: { action: 'UNDER_REVIEW', new_status: 'UNDER_REVIEW' } })
      }
      return jsonResponse({ candidates: [candidate({ candidate_id: 'window:w-p', status: postCount > 0 ? 'UNDER_REVIEW' : 'ANOMALY' })], verified: [] })
    })

    render(<ThreatKnowledgeBase />)
    const row = (await screen.findByText('window:w-p')).closest('tr')
    await userEvent.type(within(row).getByLabelText('Reason (required)'), 'checking')
    const submit = within(row).getByRole('button', { name: /submit review/i })
    await userEvent.click(submit)

    await waitFor(() => expect(postCount).toBe(1))
    expect(within(row).getByRole('button', { name: /submitting/i })).toBeDisabled()

    resolvePost()
    expect(await screen.findByText(/updated to UNDER_REVIEW/i)).toBeInTheDocument()
    expect(postCount).toBe(1)
  })

  it('distinguishes verified threats from unreviewed candidates', async () => {
    installFetchMock(
      routes({
        candidates: [candidate({ candidate_id: 'window:w-cand', status: 'ANOMALY' })],
        verified: [{ candidate_id: 'window:w-ver', status: 'VERIFIED_THREAT', source: 'monitoring_window', added_at: 1700000000 }],
      })
    )
    render(<ThreatKnowledgeBase />)
    expect(await screen.findByText('window:w-cand')).toBeInTheDocument()
    expect(screen.getByText('window:w-ver')).toBeInTheDocument()
    expect(screen.getByText('Threat Candidates')).toBeInTheDocument()
    expect(screen.getByText('Verified Threats')).toBeInTheDocument()
    // candidate is reviewable, verified is listed separately
    const candRow = screen.getByText('window:w-cand').closest('tr')
    expect(within(candRow).getByRole('button', { name: /submit review/i })).toBeInTheDocument()
  })

  it('shows linked sandbox evidence for a candidate in an expandable detail row', async () => {
    const evidence = {
      evidence_type: 'controlled_sandbox_simulation',
      scenario: 'NORMAL_BEHAVIOUR',
      window_id: 'w-1',
      candidate_id: 'window:w-1',
      behaviour_deviation_score: 42.0,
      category: 'MEDIUM',
      top_contributors: [{ feature: 'file_count', contribution: 2.1 }],
      feature_deviations: [
        { feature: 'file_count', current_value: 3, baseline_mean: 1.6, absolute_difference: 1.4, normalized_deviation: 1.2 },
      ],
      disclaimer: 'Controlled sandbox simulation only. This is not malware execution and is not proof of an attack.',
    }
    installFetchMock(
      routes({
        candidates: [candidate({ candidate_id: 'window:w-1', evidence: { sandbox_verification: evidence } })],
        verified: [],
      })
    )
    render(<ThreatKnowledgeBase />)
    expect(await screen.findByText('window:w-1')).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: /view evidence/i }))
    const detail = await screen.findByTestId('sandbox-evidence-window:w-1')
    expect(within(detail).getByText('controlled_sandbox_simulation')).toBeInTheDocument()
    expect(within(detail).getByText('NORMAL_BEHAVIOUR')).toBeInTheDocument()
    expect(within(detail).getByText(/not malware execution/i)).toBeInTheDocument()
    expect(within(detail).getByText('Top behavioural contributors')).toBeInTheDocument()
  })

  it('does not auto-verify candidates on page load', async () => {
    const fetchMock = installFetchMock(routes({ candidates: [candidate()], verified: [] }))
    render(<ThreatKnowledgeBase />)
    await screen.findByText('window:w-1')
    const calls = fetchMock.mock.calls
    for (const call of calls) {
      const method = call[1] ? call[1].method : 'GET'
      expect(method).toBe('GET')
    }
  })

  it('shows verified candidates in Controlled Learning and requires a reason and actor', async () => {
    installFetchMock(
      routes({
        candidates: [
          candidate({ candidate_id: 'window:w-learn', status: 'VERIFIED_THREAT' }),
          candidate({ candidate_id: 'window:w-open', status: 'ANOMALY' }),
        ],
        verified: [],
      })
    )
    render(<ThreatKnowledgeBase />)
    expect(await screen.findByText('Controlled Learning')).toBeInTheDocument()
    const learning = await screen.findByTestId('controlled-learning')
    expect(await within(learning).findByText('Verified candidate: window:w-learn')).toBeInTheDocument()
    expect(within(learning).queryByText('Verified candidate: window:w-open')).toBeNull()
    expect(within(learning).getByText(/Retraining performed:/i)).toBeInTheDocument()

    const approve = within(learning).getByRole('button', { name: /approve for learning/i })
    expect(approve).toBeDisabled()
    await userEvent.type(within(learning).getByLabelText('Learning reason (required)'), 'confirmed malicious')
    expect(approve).toBeEnabled()
    await userEvent.clear(within(learning).getByLabelText('Reviewer actor (required)'))
    expect(approve).toBeDisabled()
  })

  it('requires confirmation, sends approval payload and shows version history', async () => {
    let approveCall = null
    let approved = false
    const fetchMock = installFetchMock(routes({ candidates: [], verified: [] }))
    fetchMock.mockImplementation(async (url, init = {}) => {
      const u = String(url)
      if (u.includes('/approve-for-learning') && init.method === 'POST') {
        approveCall = { url: u, body: JSON.parse(init.body) }
        approved = true
        return jsonResponse({ approved: true, candidate_id: 'window:w-learn', extension_version: 1, retraining_performed: false })
      }
      if (u.endsWith('/api/v1/threats/learning')) {
        return jsonResponse(
          approved
            ? learningData({
                latest_version: 1,
                approval_count: 1,
                approved_candidate_ids: ['window:w-learn'],
                extension_files: ['extension_v1.json'],
                approvals: [
                  {
                    candidate_id: 'window:w-learn',
                    extension_version: 1,
                    actor: 'analyst-alice',
                    reason: 'confirmed malicious',
                    approved_at: 1700000100,
                    verification_status: 'VERIFIED_THREAT',
                    extension_file: 'extension_v1.json',
                  },
                ],
              })
            : learningData()
        )
      }
      return jsonResponse({
        candidates: [candidate({ candidate_id: 'window:w-learn', status: 'VERIFIED_THREAT' })],
        verified: [],
      })
    })

    render(<ThreatKnowledgeBase />)
    const learning = await screen.findByTestId('controlled-learning')
    await userEvent.type(within(learning).getByLabelText('Learning reason (required)'), 'confirmed malicious')
    const actor = within(learning).getByLabelText('Reviewer actor (required)')
    await userEvent.clear(actor)
    await userEvent.type(actor, 'analyst-alice')
    await userEvent.click(within(learning).getByRole('button', { name: /approve for learning/i }))

    expect(await within(learning).findByText(/Confirm learning approval for/i)).toBeInTheDocument()
    expect(approveCall).toBeNull()
    await userEvent.click(within(learning).getByRole('button', { name: /confirm learning approval/i }))

    await waitFor(() => expect(approveCall).not.toBeNull())
    expect(approveCall.url).toContain('/api/v1/threats/window%3Aw-learn/approve-for-learning')
    expect(approveCall.body).toEqual({ reason: 'confirmed malicious', actor: 'analyst-alice' })
    expect(await within(learning).findByRole('status')).toHaveTextContent(/approved for learning as extension v1/i)
    expect(within(learning).getByText(/No model retraining was performed/i)).toBeInTheDocument()
    await waitFor(() => expect(within(learning).getByText('v1')).toBeInTheDocument())
    expect(within(learning).getByText('analyst-alice')).toBeInTheDocument()
  })

  it('shows approval errors without hiding existing candidates', async () => {
    const fetchMock = installFetchMock(routes({ candidates: [], verified: [] }))
    fetchMock.mockImplementation(async (url, init = {}) => {
      const u = String(url)
      if (u.includes('/approve-for-learning') && init.method === 'POST') {
        return jsonResponse({ detail: 'candidate already approved' }, 409)
      }
      if (u.endsWith('/api/v1/threats/learning')) return jsonResponse(learningData())
      return jsonResponse({
        candidates: [candidate({ candidate_id: 'window:w-learn', status: 'VERIFIED_THREAT' })],
        verified: [],
      })
    })

    render(<ThreatKnowledgeBase />)
    const learning = await screen.findByTestId('controlled-learning')
    await userEvent.type(within(learning).getByLabelText('Learning reason (required)'), 'confirmed')
    await userEvent.click(within(learning).getByRole('button', { name: /approve for learning/i }))
    await userEvent.click(within(learning).getByRole('button', { name: /confirm learning approval/i }))

    expect(await within(learning).findByRole('alert')).toHaveTextContent('candidate already approved')
    expect(within(learning).getByText('Verified candidate: window:w-learn')).toBeInTheDocument()
  })

  it('shows already approved and persisted version history from the backend', async () => {
    installFetchMock(
      routes(
        {
          candidates: [candidate({ candidate_id: 'window:w-learn', status: 'VERIFIED_THREAT' })],
          verified: [],
        },
        {
          learning: learningData({
            latest_version: 2,
            approval_count: 2,
            approved_candidate_ids: ['window:w-learn', 'window:w-two'],
            extension_files: ['extension_v1.json', 'extension_v2.json'],
            approvals: [
              {
                candidate_id: 'window:w-two',
                extension_version: 2,
                actor: 'analyst-bob',
                reason: 'second pattern',
                approved_at: 1700000200,
                verification_status: 'VERIFIED_THREAT',
                extension_file: 'extension_v2.json',
              },
              {
                candidate_id: 'window:w-learn',
                extension_version: 1,
                actor: 'analyst-alice',
                reason: 'first pattern',
                approved_at: 1700000100,
                verification_status: 'VERIFIED_THREAT',
                extension_file: 'extension_v1.json',
              },
            ],
          }),
        }
      )
    )
    render(<ThreatKnowledgeBase />)
    const learning = await screen.findByTestId('controlled-learning')
    expect(await within(learning).findByText('Already approved for learning.')).toBeInTheDocument()
    expect(within(learning).queryByRole('button', { name: /approve for learning/i })).toBeNull()
    expect(within(learning).getByText('v2')).toBeInTheDocument()
    expect(within(learning).getByText('first pattern')).toBeInTheDocument()
    expect(within(learning).getByText('analyst-bob')).toBeInTheDocument()
  })

  it('links a TKB candidate to the sandbox with the candidate ID prefilled', async () => {
    installFetchMock(routes({ candidates: [candidate({ candidate_id: 'window:w-1' })], verified: [] }))
    render(<ThreatKnowledgeBase />)
    const row = (await screen.findByText('window:w-1')).closest('tr')
    const link = within(row).getByRole('link', { name: /verify in sandbox/i })
    expect(link).toHaveAttribute('href', '/sandbox?candidate_id=window%3Aw-1')
  })
})
