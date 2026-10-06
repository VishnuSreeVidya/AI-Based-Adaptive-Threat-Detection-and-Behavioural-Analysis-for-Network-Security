import React from 'react'
import { NavLink } from 'react-router-dom'
import { NAV_ITEMS } from '../../constants'
import { cn } from '../../utils/format'

const ICONS = {
  Dashboard: '◆',
  'Threat Detection': '▲',
  'Behaviour Analysis': '◈',
  'Continuous Monitoring': '◉',
  'Sandbox Analysis': '□',
  'Threat Knowledge Base': '▤',
  'System / API Status': '◍',
}

export function Sidebar({ open, onClose }) {
  return (
    <nav className={cn('sidebar', open && 'sidebar--open')} aria-label="Main navigation">
      <div className="sidebar__brand">
        <div className="sidebar__logo" aria-hidden="true">AI</div>
        <div>
          <div className="sidebar__name">Adaptive Threat Detection</div>
          <div className="sidebar__sub">SOC Research Dashboard</div>
        </div>
      </div>
      <div className="sidebar__nav">
        {NAV_ITEMS.map((item) => (
          <NavLink
            key={item.to}
            to={item.to}
            end={item.end}
            className={({ isActive }) => cn('nav-link', isActive && 'nav-link--active')}
            onClick={onClose}
          >
            <span className="nav-link__icon" aria-hidden="true">{ICONS[item.label] || '•'}</span>
            {item.label}
          </NavLink>
        ))}
      </div>
      <div className="sidebar__footer">
        Phase 12 · React dashboard
        <br />
        Backend API v1.0.0 (Phases 1–11)
      </div>
    </nav>
  )
}

export default Sidebar