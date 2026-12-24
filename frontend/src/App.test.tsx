import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, fireEvent, waitFor } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { Activity } from 'lucide-react'
import { Dashboard } from './pages/Dashboard'
import { ForgotPassword } from './pages/ForgotPassword'
import { ResetPassword } from './pages/ResetPassword'
import { VerifyEmail } from './pages/VerifyEmail'
import { SessionExpired } from './pages/SessionExpired'
import { ProfileSecurity } from './pages/ProfileSecurity'
import { EmptyState, ErrorBanner } from './components/common/EmptyState'
import { MetricCard } from './components/common/MetricCard'
import { PageHeader } from './components/common/PageHeader'
import { LiveStatusIndicator, PredictionBadge, SeverityBadge } from './components/common/SeverityBadge'
import { AppSidebar, NAV_GROUPS } from './components/layout/AppSidebar'
import { ToastProvider } from './components/common/ToastContext'
import { AuthProvider, useAuth } from './context/AuthContext'
import { App } from './App'

if (typeof globalThis.ResizeObserver === 'undefined') {
  globalThis.ResizeObserver = class ResizeObserver {
    observe() {}
    unobserve() {}
    disconnect() {}
  }
}

describe('SentinelX Frontend Auth, Protected Routes, and Core Components', () => {
  beforeEach(() => {
    vi.restoreAllMocks()
  })

  it('opens directly into the SOC dashboard as SUPER_ADMIN without a login page', async () => {
    window.history.pushState({}, '', '/settings')
    render(<App />)
    await waitFor(() => {
      expect(screen.getAllByText('Settings').length).toBeGreaterThan(0)
      expect(screen.getAllByText(/admin/i).length).toBeGreaterThan(0)
    })
  })

  it('keeps admin session active on AuthProvider', async () => {
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })

    const AdminProbe = () => {
      const { user, isSuperAdmin } = useAuth()
      return (
        <div>
          <span>{user ? `user:${user.username}:${user.role}` : 'guest'}</span>
          <span>{isSuperAdmin ? 'super-admin' : 'non-admin'}</span>
        </div>
      )
    }

    render(
      <QueryClientProvider client={qc}>
        <AuthProvider>
          <MemoryRouter initialEntries={['/']}>
            <Routes>
              <Route path="/" element={<AdminProbe />} />
            </Routes>
          </MemoryRouter>
        </AuthProvider>
      </QueryClientProvider>
    )

    await waitFor(() => {
      expect(screen.getByText('user:admin:SUPER_ADMIN')).toBeTruthy()
      expect(screen.getByText('super-admin')).toBeTruthy()
    })
  })

  it('renders dashboard and security pages cleanly', () => {
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={qc}>
        <ToastProvider>
          <AuthProvider>
            <MemoryRouter>
              <Dashboard />
              <ForgotPassword />
              <ResetPassword />
              <VerifyEmail />
              <SessionExpired />
              <ProfileSecurity />
            </MemoryRouter>
          </AuthProvider>
        </ToastProvider>
      </QueryClientProvider>
    )
    expect(screen.getByText('Security Operations Center')).toBeTruthy()
    expect(screen.getByText('Forgot Password')).toBeTruthy()
    expect(screen.getByRole('heading', { name: 'Reset Password' })).toBeTruthy()
    expect(screen.getByText('Verify Email Address')).toBeTruthy()
    expect(screen.getByText('Session Expired')).toBeTruthy()
    expect(screen.getByText('Profile & Security Settings')).toBeTruthy()
  })

  it('renders EmptyState, ErrorBanner, AppSidebar, MetricCard, PageHeader, and Badges', () => {
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    const onToggle = vi.fn()
    render(
      <QueryClientProvider client={qc}>
        <AuthProvider>
          <MemoryRouter>
            <EmptyState title="No Records" message="Nothing here yet" />
            <ErrorBanner message="Backend error occurred" />
            <AppSidebar
              collapsed={false}
              onToggleCollapse={onToggle}
              mobileOpen={false}
              onCloseMobile={() => {}}
            />
            <PageHeader title="Threat Operations" subtitle="Live inspection telemetry" />
            <MetricCard label="Active Alerts" value={42} description="Last 24h" icon={Activity} tone="critical" />
            <SeverityBadge severity="CRITICAL" />
            <PredictionBadge prediction="ATTACK" />
            <LiveStatusIndicator status="RUNNING" mode="LIVE_CAPTURE" />
          </MemoryRouter>
        </AuthProvider>
      </QueryClientProvider>
    )
    expect(NAV_GROUPS.length).toBe(6)
    expect(screen.getByText('No Records')).toBeTruthy()
    expect(screen.getByText('Backend error occurred')).toBeTruthy()
    expect(screen.getByText('Threat Operations')).toBeTruthy()
    expect(screen.getByText('42')).toBeTruthy()
    const collapseBtn = screen.getByTitle('Collapse sidebar')
    fireEvent.click(collapseBtn)
    expect(onToggle).toHaveBeenCalledTimes(1)
  })
})
