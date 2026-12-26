import React, { useEffect, useState } from 'react'
import { useApiRequest } from '../../hooks/useApiRequest'
import { api } from '../../services/api'
import { MONITORING_STATES } from '../../constants'
import { cn } from '../../utils/format'
import { applyTheme, getPreferredTheme } from '../../utils/theme'

const STATE_CLASS = {
  RUNNING: 'dot-running',
  STOPPED: 'dot-stopped',
  PAUSED: 'dot-paused',
}

function SunIcon() {
  return (
    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <circle cx="12" cy="12" r="4" />
      <path d="M12 2v2.5M12 19.5V22M4.22 4.22l1.77 1.77M17.01 17.01l1.77 1.77M2 12h2.5M19.5 12H22M4.22 19.78l1.77-1.77M17.01 6.99l1.77-1.77" />
    </svg>
  )
}

function MoonIcon() {
  return (
    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d="M21 12.79A9 9 0 1 1 11.21 3c.2 0 .4 0 .6.02A7 7 0 0 0 21 12.17c0 .21.01.41 0 .62Z" />
    </svg>
  )
}

export function Header({ onToggleSidebar, title }) {
  const [theme, setTheme] = useState(() => getPreferredTheme())
  const health = useApiRequest(() => api.health(), { interval: 10000 })
  const monitor = useApiRequest(() => api.monitoring.status(), { interval: 10000 })
  const connected = health.data !== undefined && !health.error
  const monState = monitor.data ? monitor.data.state : null
  const stateLabel = MONITORING_STATES[monState]

  useEffect(() => {
    applyTheme(theme)
  }, [theme])

  const onThemeToggle = () => {
    setTheme((t) => (t === 'dark' ? 'light' : 'dark'))
  }

  return (
    <header className="topbar">
      <button
        type="button"
        className="topbar__burger"
        onClick={onToggleSidebar}
        aria-label="Open navigation menu"
      >
        <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" aria-hidden="true">
          <path d="M4 7h16M4 12h16M4 17h16" />
        </svg>
      </button>
      <div className="topbar__heading">
        <div className="topbar__title">AI Adaptive Threat Detection</div>
        <div className="topbar__path">{title}</div>
      </div>
      <div className="topbar__spacer" />
      <span className="topbar__chip" title={connected ? 'Backend is reachable' : 'Backend connection unavailable'}>
        <span
          className={cn('dot', connected ? 'dot-running' : 'dot-stopped')}
          aria-hidden="true"
        />
        API {connected ? 'connected' : 'unavailable'}
      </span>
      <span className="topbar__chip" title="Current monitoring state">
        <span className={cn('dot', monState ? STATE_CLASS[monState] || 'dot-stopped' : 'dot-stopped')} aria-hidden="true" />
        Monitoring {stateLabel ? stateLabel.label : 'unknown'}
      </span>
      <button
        type="button"
        className="theme-toggle"
        onClick={onThemeToggle}
        aria-label={theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'}
        title={theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'}
      >
        {theme === 'dark' ? <SunIcon /> : <MoonIcon />}
        <span className="theme-toggle__label">{theme === 'dark' ? 'Light' : 'Dark'}</span>
      </button>
    </header>
  )
}

export default Header
