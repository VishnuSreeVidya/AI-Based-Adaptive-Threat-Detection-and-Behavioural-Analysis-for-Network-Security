import React from 'react'
import { cn } from '../../utils/format'

export function Spinner({ label = 'Loading…', className = '' }) {
  return (
    <div role="status" aria-live="polite" className={cn('center-state', className)}>
      <div className="spinner" aria-hidden="true" />
      <div className="center-state__title">{label}</div>
    </div>
  )
}

export function LoadingState({ label = 'Loading…', skeleton = false }) {
  if (!skeleton) return <Spinner label={label} />
  return (
    <div role="status" aria-label={label} className="skeleton">
      <span className="skeleton__line" style={{ width: '45%' }} />
      <span className="skeleton__line" style={{ width: '80%' }} />
      <span className="skeleton__line" style={{ width: '62%' }} />
      <span className="skeleton__line" style={{ width: '72%' }} />
    </div>
  )
}

export function EmptyState({ title = 'No data available', hint, children }) {
  return (
    <div role="status" className="center-state">
      <div className="center-state__title">{title}</div>
      {hint ? <div className="center-state__hint">{hint}</div> : null}
      {children}
    </div>
  )
}

export function ErrorState({ error, onRetry, message }) {
  let detail = message || 'Request failed'
  if (error) {
    const statusText =
      error.status === 0 ? 'API unavailable' : `HTTP ${error.status}`
    detail = `${statusText} — ${error.message || 'Request failed'}`
  }
  return (
    <div role="alert" className="center-state">
      <div className="center-state__title">Request failed</div>
      <div className="center-state__hint">{detail}</div>
      {onRetry ? (
        <button type="button" className="btn" onClick={onRetry}>
          Retry
        </button>
      ) : null}
    </div>
  )
}

export default Spinner

