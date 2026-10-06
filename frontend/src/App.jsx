import React from 'react'
import { BrowserRouter, Routes, Route } from 'react-router-dom'
import { AppLayout } from './components/layout/AppLayout'
import { Dashboard } from './pages/Dashboard'
import { ThreatDetection } from './pages/ThreatDetection'
import { BehaviourAnalysis } from './pages/BehaviourAnalysis'
import { Monitoring } from './pages/Monitoring'
import { Sandbox } from './pages/Sandbox'
import { ThreatKnowledgeBase } from './pages/ThreatKnowledgeBase'
import { SystemStatus } from './pages/SystemStatus'

export function AppRoutes() {
  return (
    <Routes>
      <Route element={<AppLayout />}>
        <Route path="/" element={<Dashboard />} />
        <Route path="/threat-detection" element={<ThreatDetection />} />
        <Route path="/behaviour-analysis" element={<BehaviourAnalysis />} />
        <Route path="/monitoring" element={<Monitoring />} />
        <Route path="/sandbox" element={<Sandbox />} />
        <Route path="/threat-knowledge-base" element={<ThreatKnowledgeBase />} />
        <Route path="/system-status" element={<SystemStatus />} />
        <Route path="*" element={<Dashboard />} />
      </Route>
    </Routes>
  )
}

export default function App() {
  return (
    <BrowserRouter>
      <AppRoutes />
    </BrowserRouter>
  )
}