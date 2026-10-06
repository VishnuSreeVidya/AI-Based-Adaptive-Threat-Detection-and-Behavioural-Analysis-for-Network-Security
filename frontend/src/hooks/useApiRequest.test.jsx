import React from 'react'
import { describe, it, expect, vi, afterEach } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { useApiRequest } from './useApiRequest'
import { cleanupFetchMock, installFetchMock, installFetchError, jsonResponse } from '../test/server'

function Probe({ url, options, renderState }) {
  const { data, error, loading, trigger, retry } = useApiRequest(
    () => fetch(url).then((r) => r.json()),
    options
  )
  return (
    <div>
      <span data-testid="loading">{String(loading)}</span>
      <span data-testid="data">{data ? JSON.stringify(data) : 'undefined'}</span>
      <span data-testid="error">{error ? error.message : 'none'}</span>
      <button type="button" onClick={() => trigger()}>trigger</button>
      <button type="button" onClick={() => retry()}>retry</button>
      {renderState ? renderState({ data, error, loading, trigger }) : null}
    </div>
  )
}

describe('useApiRequest hook', () => {
  afterEach(() => cleanupFetchMock())

  it('starts in a loading state and resolves to data', async () => {
    installFetchMock({ 'GET /x': jsonResponse({ ok: 1 }) })
    render(<Probe url="http://127.0.0.1:8001/x" />)
    expect(screen.getByTestId('loading').textContent).toBe('true')
    await waitFor(() => expect(screen.getByTestId('loading').textContent).toBe('false'))
    expect(screen.getByTestId('data').textContent).toContain('"ok":1')
    expect(screen.getByTestId('error').textContent).toBe('none')
  })

  it('surfaces an error and clears stale data', async () => {
    installFetchError()
    render(<Probe url="http://127.0.0.1:8001/x" />)
    await waitFor(() => expect(screen.getByTestId('loading').textContent).toBe('false'))
    expect(screen.getByTestId('error').textContent).toContain('Failed to fetch')
    expect(screen.getByTestId('data').textContent).toBe('undefined')
  })

  it('supports retry after a failure', async () => {
    let fail = true
    const fetchMock = vi.fn(async () => {
      if (fail) throw new TypeError('Failed to fetch')
      return jsonResponse({ ok: 2 })
    })
    vi.stubGlobal('fetch', fetchMock)
    render(<Probe url="http://127.0.0.1:8001/x" />)
    await waitFor(() => expect(screen.getByTestId('error').textContent).toContain('Failed to fetch'))
    fail = false
    await userEvent.click(screen.getByText('retry'))
    await waitFor(() => expect(screen.getByTestId('data').textContent).toContain('"ok":2'))
    expect(screen.getByTestId('error').textContent).toBe('none')
  })

  it('does not auto-run in lazy mode until triggered', async () => {
    const fetchMock = installFetchMock({ 'GET /x': jsonResponse({ ok: 3 }) })
    render(<Probe url="http://127.0.0.1:8001/x" options={{ lazy: true }} />)
    expect(fetchMock).not.toHaveBeenCalled()
    expect(screen.getByTestId('loading').textContent).toBe('false')
    await userEvent.click(screen.getByText('trigger'))
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1))
    await waitFor(() => expect(screen.getByTestId('data').textContent).toContain('"ok":3'))
  })
})