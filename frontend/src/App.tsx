import React from 'react'
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { AuthProvider } from './context/AuthContext'
import { ToastProvider } from './components/common/ToastContext'
import { AppLayout } from './components/layout/AppLayout'
import { Dashboard } from './pages/Dashboard'
import { LiveMonitoring } from './pages/LiveMonitoring'
import { NetworkFlows } from './pages/NetworkFlows'
import { ThreatDetection } from './pages/ThreatDetection'
import { UnknownThreats } from './pages/UnknownThreats'
import { IntrusionLogs } from './pages/IntrusionLogs'
import { BehaviourAnalysis } from './pages/BehaviourAnalysis'
import { ThreatIntelligence } from './pages/ThreatIntelligence'
import { MitreAttack } from './pages/MitreAttack'
import { IncidentManagement } from './pages/IncidentManagement'
import { ModelAnalytics } from './pages/ModelAnalytics'
import { DatasetIntelligence } from './pages/DatasetIntelligence'
import { Prevention } from './pages/Prevention'
import { Reports } from './pages/Reports'
import { SystemHealth } from './pages/SystemHealth'
import { Settings } from './pages/Settings'
import { NotFound } from './pages/NotFound'

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      retry: 1,
      refetchOnWindowFocus: false,
    },
  },
})

export const App: React.FC = () => (
  <QueryClientProvider client={queryClient}>
    <ToastProvider>
      <AuthProvider>
        <BrowserRouter>
          <Routes>
            <Route path="/login" element={<Navigate to="/" replace />} />
            <Route path="/register" element={<Navigate to="/" replace />} />
            <Route path="/" element={<AppLayout />}>
              <Route index element={<Dashboard />} />
              <Route path="monitoring" element={<LiveMonitoring />} />
              <Route path="flows" element={<NetworkFlows />} />
              <Route path="detection" element={<ThreatDetection />} />
              <Route path="unknown-threats" element={<UnknownThreats />} />
              <Route path="logs" element={<IntrusionLogs />} />
              <Route path="behaviour" element={<BehaviourAnalysis />} />
              <Route path="threat-intel" element={<ThreatIntelligence />} />
              <Route path="mitre" element={<MitreAttack />} />
              <Route path="incidents" element={<IncidentManagement />} />
              <Route path="models" element={<ModelAnalytics />} />
              <Route path="datasets" element={<DatasetIntelligence />} />
              <Route path="prevention" element={<Prevention />} />
              <Route path="reports" element={<Reports />} />
              <Route path="system-health" element={<SystemHealth />} />
              <Route path="settings" element={<Settings />} />
            </Route>
            <Route path="*" element={<NotFound />} />
          </Routes>
        </BrowserRouter>
      </AuthProvider>
    </ToastProvider>
  </QueryClientProvider>
)

export default App
