import { describe, it, expect, vi } from 'vitest'
import { render, screen, fireEvent } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { Activity } from 'lucide-react'
import { Login } from './pages/Login'
import { EmptyState, ErrorBanner } from './components/common/EmptyState'
import { MetricCard } from './components/common/MetricCard'
import { PageHeader } from './components/common/PageHeader'
import { LiveStatusIndicator, PredictionBadge, SeverityBadge } from './components/common/SeverityBadge'
import { AppSidebar, NAV_GROUPS } from './components/layout/AppSidebar'
import { AuthProvider } from './context/AuthContext'

describe('SentinelX Frontend Core Components', () => {
  it('renders Login page with email and password inputs', () => {
    const qc = new QueryClient()
    render(
      <QueryClientProvider client={qc}>
        <AuthProvider>
          <MemoryRouter>
            <Login />
          </MemoryRouter>
        </AuthProvider>
      </QueryClientProvider>
    )
    expect(screen.getByText('SentinelX SOC')).toBeTruthy()
    expect(screen.getByPlaceholderText('operator@sentinelx.io')).toBeTruthy()
    expect(screen.getByPlaceholderText('••••••••')).toBeTruthy()
    expect(screen.getByRole('button', { name: /sign in/i })).toBeTruthy()
  })

  it('renders EmptyState and ErrorBanner components', () => {
    render(
      <div>
        <EmptyState title="No Records" message="Nothing here yet" />
        <ErrorBanner message="Backend error occurred" />
      </div>
    )
    expect(screen.getByText('No Records')).toBeTruthy()
    expect(screen.getByText('Backend error occurred')).toBeTruthy()
  })

  it('renders redesigned AppSidebar groups and supports collapse toggle', () => {
    const onToggle = vi.fn()
    render(
      <AuthProvider>
        <MemoryRouter>
          <AppSidebar
            collapsed={false}
            onToggleCollapse={onToggle}
            mobileOpen={false}
            onCloseMobile={() => {}}
          />
        </MemoryRouter>
      </AuthProvider>
    )
    expect(NAV_GROUPS.length).toBe(6)
    expect(screen.getByText('OVERVIEW')).toBeTruthy()
    expect(screen.getByText('MONITOR')).toBeTruthy()
    expect(screen.getByText('INVESTIGATE')).toBeTruthy()
    expect(screen.getByText('INTELLIGENCE')).toBeTruthy()
    expect(screen.getByText('RESPOND')).toBeTruthy()
    expect(screen.getByText('SYSTEM')).toBeTruthy()
    expect(screen.getByText('Network Flows')).toBeTruthy()

    const collapseBtn = screen.getByTitle('Collapse sidebar')
    fireEvent.click(collapseBtn)
    expect(onToggle).toHaveBeenCalledTimes(1)
  })

  it('renders MetricCard, PageHeader, and SOC status badges', () => {
    render(
      <div>
        <PageHeader title="Threat Operations" subtitle="Live inspection telemetry" />
        <MetricCard label="Active Alerts" value={42} description="Last 24h" icon={Activity} tone="critical" />
        <SeverityBadge severity="CRITICAL" />
        <PredictionBadge prediction="ATTACK" />
        <LiveStatusIndicator status="RUNNING" mode="LIVE_CAPTURE" />
      </div>
    )
    expect(screen.getByText('Threat Operations')).toBeTruthy()
    expect(screen.getByText('Active Alerts')).toBeTruthy()
    expect(screen.getByText('42')).toBeTruthy()
    expect(screen.getByText('CRITICAL')).toBeTruthy()
    expect(screen.getByText('ATTACK')).toBeTruthy()
    expect(screen.getByText('RUNNING')).toBeTruthy()
  })
})
