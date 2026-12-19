import React from 'react'
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { AuthProvider, useAuth } from './context/AuthContext'
import { ToastProvider } from './components/common/ToastContext'
import { AppLayout } from './components/layout/AppLayout'
import { Login } from './pages/Login'
import { Register } from './pages/Register'
import { ForgotPassword } from './pages/ForgotPassword'
import { ResetPassword } from './pages/ResetPassword'
import { VerifyEmail } from './pages/VerifyEmail'
import { SessionExpired } from './pages/SessionExpired'
import { ProfileSecurity } from './pages/ProfileSecurity'
import { Dashboard } from './pages/Dashboard'
import { LiveMonitoring } from './pages/LiveMonitoring'
import { NetworkFlows } from './pages/NetworkFlows'
import { ThreatDetection } from './pages/ThreatDetection'
import { UnknownThreats } from './pages/UnknownThreats'
import { IntrusionLogs } from './pages/IntrusionLogs'
import { BehaviourAnalysis } from './pages/BehaviourAnalysis'
import { AttackCampaigns } from './pages/AttackCampaigns'
import { NetworkTopology } from './pages/NetworkTopology'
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

const ProtectedRoute: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const { user, loading, sessionExpired } = useAuth()
  if (loading) {
    return (
      <div className="min-h-screen bg-[#0B0C0F] text-[#9CA3AF] flex items-center justify-center text-[13px]">
        Verifying session...
      </div>
    )
  }
  if (!user) {
    return <Navigate to={sessionExpired ? '/session-expired' : '/login'} replace />
  }
  return <>{children}</>
}

export const App: React.FC = () => (
  <QueryClientProvider client={queryClient}>
    <ToastProvider>
      <AuthProvider>
        <BrowserRouter>
          <Routes>
            <Route path="/login" element={<Login />} />
            <Route path="/register" element={<Register />} />
            <Route path="/forgot-password" element={<ForgotPassword />} />
            <Route path="/reset-password" element={<ResetPassword />} />
            <Route path="/verify-email" element={<VerifyEmail />} />
            <Route path="/session-expired" element={<SessionExpired />} />
            <Route
              path="/"
              element={
                <ProtectedRoute>
                  <AppLayout />
                </ProtectedRoute>
              }
            >
              <Route index element={<Dashboard />} />
              <Route path="profile" element={<ProfileSecurity />} />
              <Route path="monitoring" element={<LiveMonitoring />} />
              <Route path="flows" element={<NetworkFlows />} />
              <Route path="detection" element={<ThreatDetection />} />
              <Route path="unknown-threats" element={<UnknownThreats />} />
              <Route path="logs" element={<IntrusionLogs />} />
              <Route path="behaviour" element={<BehaviourAnalysis />} />
              <Route path="campaigns" element={<AttackCampaigns />} />
              <Route path="topology" element={<NetworkTopology />} />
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
