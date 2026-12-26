import React from 'react'
import { NavLink } from 'react-router-dom'
import { NAV_ITEMS } from '../../constants'
import { cn } from '../../utils/format'

function Icon({ name }) {
  const common = { width: 18, height: 18, viewBox: '0 0 24 24', fill: 'none', stroke: 'currentColor', strokeWidth: 1.8, strokeLinecap: 'round', strokeLinejoin: 'round', 'aria-hidden': true }
  switch (name) {
    case 'dashboard':
      return <svg {...common}><path d="M3 3h7v7H3zM14 3h7v7h-7zM14 14h7v7h-7zM3 14h7v7H3z" /></svg>
    case 'shield':
      return <svg {...common}><path d="M12 3 20 6v6c0 5-3.5 7.5-8 9-4.5-1.5-8-4-8-9V6l8-3Z" /><path d="m9 12 2 2 4-5" /></svg>
    case 'activity':
      return <svg {...common}><path d="M3 12h4l2 7 4-14 2 7h6" /></svg>
    case 'monitor':
      return <svg {...common}><path d="M4 5h16v10H4z" /><path d="M8 19h8" /></svg>
    case 'sandbox':
      return <svg {...common}><path d="M12 2 3 7l9 5 9-5-9-5Z" /><path d="m3 7 9 5 9-5" /><path d="m3 12 9 5 9-5" /><path d="m3 17 9 5 9-5" /></svg>
    case 'book':
      return <svg {...common}><path d="M4 5.5A2.5 2.5 0 0 1 6.5 3H20v16H6.5A2.5 2.5 0 0 0 4 21z" /><path d="M4 5.5A2.5 2.5 0 0 1 6.5 8H20" /></svg>
    case 'status':
      return <svg {...common}><circle cx="12" cy="12" r="8" /><path d="M12 8v5l3 2" /></svg>
    default:
      return <svg {...common}><circle cx="12" cy="12" r="8" /></svg>
  }
}

const ICONS = {
  '/': 'dashboard',
  '/threat-detection': 'shield',
  '/behaviour-analysis': 'activity',
  '/monitoring': 'monitor',
  '/sandbox': 'sandbox',
  '/threat-knowledge-base': 'book',
  '/system-status': 'status',
}

export function Sidebar({ open, onClose }) {
  return (
    <nav className={cn('sidebar', open && 'sidebar--open')} aria-label="Main navigation">
      <div className="sidebar__brand">
        <div className="sidebar__logo" aria-hidden="true">
          <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
            <path d="M12 3 20 6v6c0 5-3.5 7.5-8 9-4.5-1.5-8-4-8-9V6l8-3Z" />
            <path d="m9 12 2 2 4-5" />
          </svg>
        </div>
        <div className="sidebar__brand-text">
          <div className="sidebar__name">Adaptive Threat Detection</div>
          <div className="sidebar__sub">Network Security Platform</div>
        </div>
      </div>
      <div className="sidebar__nav">
        <div className="sidebar__section-label">Workspace</div>
        {NAV_ITEMS.map((item) => (
          <NavLink
            key={item.to}
            to={item.to}
            end={item.end}
            className={({ isActive }) => cn('nav-link', isActive && 'nav-link--active')}
            onClick={onClose}
          >
            <span className="nav-link__icon"><Icon name={ICONS[item.to]} /></span>
            <span className="nav-link__label">{item.label}</span>
          </NavLink>
        ))}
      </div>
      <div className="sidebar__footer">
        <div className="sidebar__footer-title">AI Adaptive Security</div>
        <div className="sidebar__footer-sub">Monitoring, detection, and review</div>
      </div>
    </nav>
  )
}

export default Sidebar
