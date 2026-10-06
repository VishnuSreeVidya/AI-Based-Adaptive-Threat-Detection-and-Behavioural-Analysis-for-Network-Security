import React from 'react'
import { useApiRequest } from '../../hooks/useApiRequest'
import { api } from '../../services/api'
import { MONITORING_STATES } from '../../constants'
import { cn } from '../../utils/format'

const STATE_CLASS = {
  RUNNING: 'dot-running',
  STOPPED: 'dot-stopped',
  PAUSED: 'dot-paused',
}

export function Header({ onToggleSidebar, title }) {
  const health = useApiRequest(() => api.health(), { interval: 10000 })
  const monitor = useApiRequest(() => api.monitoring.status(), { interval: 10000 })
  const connected = health.data !== undefined && !health.error
  const monState = monitor.data ? monitor.data.state : null
  const stateLabel = MONITORING_STATES[monState]

  return (
    <header className="topbar">
      <button
        type="button"
        className="topbar__burger"
        onClick={onToggleSidebar}
        aria-label="Open navigation menu"
      >
        ☰
      </button>
      <div>
        <div className="topbar__title">AI Adaptive Threat Detection</div>
        <div className="topbar__path">{title}</div>
      </div>
      <div className="topbar__spacer" />
      <span className="topbar__chip">
        <span
          className={cn('dot', connected ? 'dot-running' : 'dot-stopped')}
          aria-hidden="true"
        />
        API {connected ? 'connected' : 'unavailable'}
      </span>
      <span className="topbar__chip">
        <span className={cn('dot', monState ? STATE_CLASS[monState] || 'dot-stopped' : 'dot-stopped')} aria-hidden="true" />
        Monitoring {stateLabel ? stateLabel.label : 'unknown'}
      </span>
    </header>
  )
}

export default Header