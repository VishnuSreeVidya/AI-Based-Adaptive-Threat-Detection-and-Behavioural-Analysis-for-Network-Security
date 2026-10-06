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
  afterEach(() => cleanupFetchMock())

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
})