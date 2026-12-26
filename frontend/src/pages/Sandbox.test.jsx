import React from 'react'
import { describe, it, expect, afterEach, vi } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { Sandbox } from './Sandbox'
import {
  installFetchMock,
  jsonResponse,
  cleanupFetchMock,
} from '../test/server'

const behaviourResponse = {
  behaviour_deviation_score: 72.5,
  category: 'HIGH',
  deviations: {
    scenario_id: 'HIGH_DATA_VOLUME',
    file_count: 4,
    data_volume: 4096,
    connection_count: 0,
  },
}

describe('Sandbox page safety', () => {
  afterEach(() => {
    cleanupFetchMock()
    window.history.replaceState({}, '', '/')
  })

  it('never exposes file upload, command, or code-execution inputs', () => {
    installFetchMock({})
    render(<Sandbox />)
    expect(document.querySelector('input[type="file"]')).toBeNull()
    expect(screen.queryByLabelText(/upload/i)).toBeNull()
    expect(screen.queryByPlaceholderText(/command|script|python|binary|path/i)).toBeNull()
    const buttons = screen.getAllByRole('button')
    for (const b of buttons) {
      const label = b.textContent
      expect(label).toMatch(/normal behaviour|data volume|file activity|connection activity|failed login|destination|multi-factor/i)
    }
  })

  it('runs only predefined controlled scenarios via POST /behaviour/sandbox', async () => {
    const fetchMock = installFetchMock({
      'POST /api/v1/behaviour/sandbox': jsonResponse(behaviourResponse),
    })
    render(<Sandbox />)
    await userEvent.click(screen.getByRole('button', { name: 'High Data Volume' }))
    await waitFor(() =>
      expect(fetchMock).toHaveBeenCalledWith(
        expect.stringContaining('/api/v1/behaviour/sandbox'),
        expect.objectContaining({ method: 'POST' })
      )
    )
    const body = JSON.parse(fetchMock.mock.calls[0][1].body)
    expect(body.scenario).toBe('HIGH_DATA_VOLUME')
    expect(body.features).toEqual({})
  })

  it('displays the scenario result returned by the backend', async () => {
    installFetchMock({ 'POST /api/v1/behaviour/sandbox': jsonResponse(behaviourResponse) })
    render(<Sandbox />)
    await userEvent.click(screen.getByRole('button', { name: 'High Data Volume' }))
    expect(await screen.findByText('72.5 / 100')).toBeInTheDocument()
    expect(screen.getByText('HIGH')).toBeInTheDocument()
  })

  it('verifies a linked monitoring window and shows simulation evidence', async () => {
    const verifyResponse = {
      window_id: 'w-link-1',
      candidate_id: null,
      scenario: 'NORMAL_BEHAVIOUR',
      evidence: {
        window_id: 'w-link-1',
        candidate_id: null,
        scenario: 'NORMAL_BEHAVIOUR',
        behaviour_deviation_score: 18.64,
        category: 'LOW',
        evidence_type: 'controlled_sandbox_simulation',
        disclaimer: 'Controlled sandbox simulation only. This is not malware execution and is not proof of an attack.',
        timestamp: 1700000000,
        top_contributors: [{ feature: 'file_count', contribution: 1.2 }],
        feature_deviations: [
          { feature: 'file_count', current_value: 2, baseline_mean: 1.6, absolute_difference: 0.4, normalized_deviation: 0.36 },
        ],
      },
      candidate: null,
    }
    const fetchMock = installFetchMock({
      'POST /api/v1/sandbox/verify': jsonResponse(verifyResponse),
    })
    render(<Sandbox />)

    // The verification action appears only after an ID is entered, so the
    // initial page keeps only the controlled scenario buttons.
    expect(screen.queryByRole('button', { name: /verify with/i })).toBeNull()
    await userEvent.type(screen.getByLabelText('Monitoring window ID'), 'w-link-1')
    await userEvent.click(screen.getByRole('button', { name: /verify with/i }))

    await waitFor(() =>
      expect(fetchMock).toHaveBeenCalledWith(
        expect.stringContaining('/api/v1/sandbox/verify'),
        expect.objectContaining({ method: 'POST' })
      )
    )
    const body = JSON.parse(fetchMock.mock.calls[0][1].body)
    expect(body).toEqual({ window_id: 'w-link-1', candidate_id: '', scenario: 'NORMAL_BEHAVIOUR' })
    expect(await screen.findByTestId('sandbox-verify-result')).toBeInTheDocument()
    expect(screen.getByText('controlled_sandbox_simulation')).toBeInTheDocument()
    expect(screen.getByText(/not malware execution/i)).toBeInTheDocument()
    expect(screen.getByText('Top behavioural contributors')).toBeInTheDocument()
    expect(screen.getByText('Feature deviation summary')).toBeInTheDocument()
  })

  it('prefills validated deep-link IDs but does not verify on page load', async () => {
    window.history.replaceState({}, '', '/sandbox?window_id=w-link-1&candidate_id=window%3Aw-1')
    const fetchMock = installFetchMock({
      'POST /api/v1/sandbox/verify': jsonResponse({
        window_id: 'w-link-1',
        candidate_id: 'window:w-1',
        scenario: 'NORMAL_BEHAVIOUR',
        evidence: {
          window_id: 'w-link-1',
          candidate_id: 'window:w-1',
          scenario: 'NORMAL_BEHAVIOUR',
          behaviour_deviation_score: 18.64,
          category: 'LOW',
          evidence_type: 'controlled_sandbox_simulation',
          disclaimer: 'Controlled sandbox simulation only. This is not malware execution and is not proof of an attack.',
          timestamp: 1700000000,
          top_contributors: [],
          feature_deviations: [],
        },
        candidate: null,
      }),
    })
    render(<Sandbox />)

    expect(screen.getByLabelText('Monitoring window ID')).toHaveValue('w-link-1')
    expect(screen.getByLabelText('TKB candidate ID')).toHaveValue('window:w-1')
    expect(screen.getByRole('button', { name: /verify with/i })).toBeEnabled()
    // Opening the page must not execute verification automatically.
    expect(fetchMock).not.toHaveBeenCalled()

    await userEvent.click(screen.getByRole('button', { name: /verify with/i }))
    await waitFor(() =>
      expect(fetchMock).toHaveBeenCalledWith(
        expect.stringContaining('/api/v1/sandbox/verify'),
        expect.objectContaining({ method: 'POST' })
      )
    )
    const body = JSON.parse(fetchMock.mock.calls[0][1].body)
    expect(body).toEqual({
      window_id: 'w-link-1',
      candidate_id: 'window:w-1',
      scenario: 'NORMAL_BEHAVIOUR',
    })
  })

  it('ignores unsafe deep-link IDs and makes no verification call', async () => {
    window.history.replaceState(
      {},
      '',
      '/sandbox?window_id=..%2F..%2Fsecret&candidate_id=%3Cscript%3E'
    )
    const fetchMock = installFetchMock({})
    render(<Sandbox />)

    expect(screen.getByLabelText('Monitoring window ID')).toHaveValue('')
    expect(screen.getByLabelText('TKB candidate ID')).toHaveValue('')
    expect(screen.queryByRole('button', { name: /verify with/i })).toBeNull()
    expect(fetchMock).not.toHaveBeenCalled()
  })
})