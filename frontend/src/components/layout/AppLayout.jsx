import React, { useState } from 'react'
import { Outlet, useLocation } from 'react-router-dom'
import { Sidebar } from './Sidebar'
import { Header } from './Header'
import { NAV_ITEMS } from '../../constants'

export function AppLayout() {
  const [sidebarOpen, setSidebarOpen] = useState(false)
  const location = useLocation()
  const current = NAV_ITEMS.find((i) =>
    i.end ? location.pathname === i.to : location.pathname.startsWith(i.to)
  )
  const title = current ? current.label : 'Dashboard'

  return (
    <div className="app-shell">
      {sidebarOpen ? <div className="backdrop" onClick={() => setSidebarOpen(false)} aria-hidden="true" /> : null}
      <Sidebar open={sidebarOpen} onClose={() => setSidebarOpen(false)} />
      <div className="main">
        <Header onToggleSidebar={() => setSidebarOpen((v) => !v)} title={title} />
        <main className="content">
          <Outlet />
        </main>
      </div>
    </div>
  )
}

export default AppLayout