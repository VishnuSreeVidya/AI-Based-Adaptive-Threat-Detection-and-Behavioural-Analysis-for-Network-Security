import React from 'react'
import { describe, it, expect, afterEach } from 'vitest'
import { render, screen } from '@testing-library/react'
import { RiskGauge } from './RiskGauge'
import { RiskFlow } from './RiskFlow'
import { DeviationBars } from './DeviationBars'
import { ErrorState, LoadingState } from './States'
import { zoneForScore } from '../../utils/format'
import { cleanupFetchMock } from '../../test/server'

describe('risk + behaviour visualizations', () => {
  afterEach(() => cleanupFetchMock())

  it('renders the risk gauge with a numeric value and category', () => {
    render(<RiskGauge value={83} />)
    const gauge = screen.getByRole('img')
    expect(gauge).toHaveAccessibleName(/83/)
    expect(gauge).toHaveAccessibleName(/HIGH/)
  })

  it('clamps out-of-range gauge values to 0-100', () => {
    const { rerender } = render(<RiskGauge value={120} />)
    expect(screen.getByRole('img')).toHaveAccessibleName(/HIGH/)
    rerender(<RiskGauge value={-5} />)
    expect(screen.getByRole('img')).toHaveAccessibleName(/LOW/)
  })

  it('uses the established risk boundaries and displays their ranges', () => {
    expect(zoneForScore(29.9).label).toBe('LOW')
    expect(zoneForScore(30).label).toBe('MEDIUM')
    expect(zoneForScore(69.9).label).toBe('MEDIUM')
    expect(zoneForScore(70).label).toBe('HIGH')

    render(<RiskGauge value={30} />)
    expect(screen.getByText('0-29 LOW')).toBeInTheDocument()
    expect(screen.getByText('30-69 MEDIUM')).toBeInTheDocument()
    expect(screen.getByText('70-100 HIGH')).toBeInTheDocument()
  })

  it('renders loading and error messages with readable punctuation', () => {
    render(
      <>
        <LoadingState />
        <ErrorState error={{ status: 503, message: 'Service unavailable' }} />
      </>
    )
    expect(screen.getByText('Loading…')).toBeInTheDocument()
    expect(screen.getByText('HTTP 503 — Service unavailable')).toBeInTheDocument()
  })

  it('renders the decision trace with the exact backend values', () => {
    render(
      <RiskFlow
        model={{
          initial_risk_score: 62,
          behaviour_deviation_score: 72,
          behavioural_adjustment: 21.5,
          refined_risk_score: 83.5,
          risk_category: 'HIGH',
          decision: 'BLOCK',
        }}
      />
    )
    expect(screen.getByText('Initial Risk')).toBeInTheDocument()
    expect(screen.getByText('+21.5')).toBeInTheDocument()
    expect(screen.getAllByText('↓').length).toBeGreaterThan(0)
    expect(screen.getByText('BLOCK')).toBeInTheDocument()
  })

  it('renders behavioural deviation bars from backend features', () => {
    render(
      <DeviationBars
        deviations={{
          scenario_id: 'HIGH_DATA_VOLUME',
          data_volume: 4096,
          failed_login_count: 0,
          connection_count: 3,
        }}
      />
    )
    expect(screen.getByText('Data Volume')).toBeInTheDocument()
    expect(screen.getByText('Connections')).toBeInTheDocument()
    expect(screen.getByText('Failed Logins')).toBeInTheDocument()
    expect(screen.getByText('4096')).toBeInTheDocument()
  })

  it('is a no-op when the backend returns no deviations', () => {
    const { container } = render(<DeviationBars deviations={{}} />)
    expect(container.firstChild).toBeNull()
  })
})