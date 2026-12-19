import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, fireEvent, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { Dashboard } from './pages/Dashboard'
import { IntrusionLogs } from './pages/IntrusionLogs'
import { IncidentManagement } from './pages/IncidentManagement'
import { Prevention } from './pages/Prevention'
import { AppSidebar, NAV_GROUPS } from './components/layout/AppSidebar'
import { ToastProvider } from './components/common/ToastContext'
import { AuthProvider } from './context/AuthContext'
import { computeBackoffDelayMs, validateWebSocketMessage } from './hooks/useWebSocket'
import * as apiService from './services/api'
import { api } from './services/api'

if (typeof globalThis.ResizeObserver === 'undefined') {
  globalThis.ResizeObserver = class ResizeObserver {
    observe() {}
    unobserve() {}
    disconnect() {}
  }
}

function renderWithProviders(ui: React.ReactElement, initialRoute = '/') {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  })
  return render(
    <QueryClientProvider client={qc}>
      <ToastProvider>
        <AuthProvider>
          <MemoryRouter initialEntries={[initialRoute]}>{ui}</MemoryRouter>
        </AuthProvider>
      </ToastProvider>
    </QueryClientProvider>
  )
}

describe('SentinelX SOC Workflows, WebSocket Resilience, Filtering, Pagination, Incidents & Prevention', () => {
  beforeEach(() => {
    vi.restoreAllMocks()
  })

  it('renders all expected SOC sidebar navigation items', () => {
    const flatLabels = NAV_GROUPS.flatMap((g) => g.items.map((i) => i.label))
    expect(flatLabels).toContain('Dashboard')
    expect(flatLabels).toContain('Live Monitoring')
    expect(flatLabels).toContain('Network Flows')
    expect(flatLabels).toContain('Network Topology')
    expect(flatLabels).toContain('Alerts & Logs')
    expect(flatLabels).toContain('Incidents & Forensics')
    expect(flatLabels).toContain('Prevention')
    expect(flatLabels).toContain('AI Model Analytics')
    expect(flatLabels).toContain('System Health')
    expect(flatLabels).toContain('Settings')

    renderWithProviders(
      <AppSidebar
        collapsed={false}
        onToggleCollapse={() => {}}
        mobileOpen={false}
        onCloseMobile={() => {}}
      />
    )
    expect(screen.getByText('Live Monitoring')).toBeTruthy()
    expect(screen.getByText('Network Topology')).toBeTruthy()
    expect(screen.getByText('Prevention')).toBeTruthy()
  })

  it('renders Dashboard data from backend APIs and shows retry banner on API failure', async () => {
    const getSpy = vi.spyOn(api, 'get').mockImplementation(async (url: string) => {
      if (url === '/api/dashboard/overview') {
        return {
          data: {
            monitoring_status: 'RUNNING',
            monitoring_mode: 'LIVE_CAPTURE',
            active_interface: 'Ethernet0',
            is_synthetic_sample_active: false,
            total_packets_captured: 12345,
            total_network_flows: 678,
            detected_intrusions: 12,
            suspicious_connections: 5,
            unknown_threats: 3,
            critical_alerts: 2,
            open_alerts: 9,
            active_incidents: 4,
            active_blocked_ips: 1,
          },
        }
      }
      if (url.startsWith('/api/dashboard/traffic')) {
        return { data: { series: [] } }
      }
      if (url === '/api/dashboard/threat-distribution') {
        return {
          data: {
            attack_distribution: [{ name: 'PortScan', value: 12 }],
            severity_distribution: [{ name: 'CRITICAL', value: 2 }],
            protocol_distribution: [{ name: 'TCP', value: 500 }],
            top_suspicious_ips: [{ source_ip: '198.51.100.10', events: 7, max_risk: 92 }],
          },
        }
      }
      if (url.startsWith('/api/detection/history')) {
        return { data: { items: [] } }
      }
      if (url.startsWith('/api/incidents')) {
        return { data: { items: [] } }
      }
      if (url === '/api/models') {
        return { data: { models: [] } }
      }
      if (url === '/api/monitoring/status') {
        return { data: { queue_utilization: 14.5 } }
      }
      if (url === '/api/prevention/status') {
        return { data: { ips_mode: 'APPROVAL_REQUIRED', emergency_disabled: false } }
      }
      return { data: {} }
    })

    renderWithProviders(<Dashboard />)
    await waitFor(() => {
      expect(screen.getByText('12,345')).toBeTruthy()
      expect(screen.getByText('14.5%')).toBeTruthy()
      expect(screen.getByText('APPROVAL_REQUIRED')).toBeTruthy()
    })

    // API failure displays ErrorBanner with Retry button
    getSpy.mockRejectedValueOnce(new Error('Network down'))
    renderWithProviders(<Dashboard />)
    await waitFor(() => {
      expect(screen.getByRole('button', { name: /retry/i })).toBeTruthy()
    })
  })

  it('validates WebSocket messages and computes exponential backoff on disconnect', () => {
    expect(computeBackoffDelayMs(0)).toBe(1000)
    expect(computeBackoffDelayMs(1)).toBe(2000)
    expect(computeBackoffDelayMs(2)).toBe(4000)
    expect(computeBackoffDelayMs(10)).toBe(30000)

    expect(validateWebSocketMessage(null)).toBeNull()
    expect(validateWebSocketMessage({ channel: 'alerts' })).toBeNull()
    const valid = validateWebSocketMessage({
      channel: 'alerts',
      event: 'new_alert',
      sequence_id: 42,
      data: { severity: 'HIGH' },
    })
    expect(valid?.event).toBe('new_alert')
    expect(valid?.sequence_id).toBe(42)
  })

  it('supports filtering and pagination in IntrusionLogs', async () => {
    const getSpy = vi.spyOn(api, 'get').mockResolvedValue({
      data: {
        page: 1,
        page_size: 20,
        total: 45,
        items: [
          {
            id: 101,
            detected_at: '2026-12-19T05:00:00Z',
            source_ip: '203.0.113.5',
            destination_ip: '10.0.0.15',
            destination_port: 22,
            protocol: 'TCP',
            prediction: 'Malicious',
            attack_category: 'BruteForce',
            confidence: 0.94,
            risk_score: 88,
            severity: 'HIGH',
          },
        ],
      },
    })

    renderWithProviders(<IntrusionLogs />)
    await waitFor(() => {
      expect(screen.getByText('203.0.113.5')).toBeTruthy()
      expect(screen.getByText(/Page 1 of 3/i)).toBeTruthy()
    })

    fireEvent.click(screen.getByRole('button', { name: /next/i }))
    await waitFor(() => {
      expect(getSpy).toHaveBeenCalledWith(expect.stringContaining('page=2'))
    })
  })

  it('renders IncidentManagement queue and details', async () => {
    vi.spyOn(api, 'get').mockImplementation(async (url: string) => {
      if (url.startsWith('/api/incidents?')) {
        return {
          data: {
            items: [
              {
                id: 7,
                incident_code: 'INC-20261219',
                title: 'SSH Brute Force Campaign',
                summary: 'Repeated auth failures',
                severity: 'HIGH',
                status: 'INVESTIGATING',
                primary_source_ip: '198.51.100.70',
                alert_count: 5,
                max_risk_score: 91,
              },
            ],
          },
        }
      }
      if (url === '/api/incidents/7') {
        return {
          data: {
            id: 7,
            incident_code: 'INC-20261219',
            title: 'SSH Brute Force Campaign',
            summary: 'Repeated auth failures',
            severity: 'HIGH',
            status: 'INVESTIGATING',
            version: 1,
            primary_source_ip: '198.51.100.70',
            alert_count: 5,
            max_risk_score: 91,
            evidence: [],
            notes: [],
            timeline: [],
          },
        }
      }
      return { data: {} }
    })

    renderWithProviders(<IncidentManagement />)
    await waitFor(() => {
      expect(screen.getByText('INC-20261219')).toBeTruthy()
      expect(screen.getByText(/Digital Evidence Vault/i)).toBeTruthy()
    })
  })

  it('renders Prevention approvals and triggers approval API for Security Admin', async () => {
    vi.spyOn(apiService, 'getStoredToken').mockReturnValue('test-token')
    vi.spyOn(api, 'get').mockImplementation(async (url: string) => {
      if (url === '/api/auth/me') {
        return {
          data: {
            id: 1,
            username: 'secadmin',
            email: 'secadmin@example.com',
            full_name: 'Sec Admin',
            role: 'SECURITY_ADMIN',
            is_active: true,
            email_verified: true,
          },
        }
      }
      if (url === '/api/prevention/status') {
        return {
          data: {
            ips_mode: 'APPROVAL_REQUIRED',
            firewall_adapter: 'simulated',
            adapter_available: true,
            adapter_message: 'Ready',
            is_simulated: true,
            emergency_disabled: false,
            max_concurrent_blocks: 100,
            protected_ips: ['127.0.0.1'],
            active_blocks: 0,
            pending_approvals: 1,
          },
        }
      }
      if (url === '/api/prevention/blocklist') {
        return {
          data: {
            ips_mode: 'APPROVAL_REQUIRED',
            firewall_adapter: 'simulated',
            emergency_disabled: false,
            protected_ips: ['127.0.0.1'],
            items: [],
          },
        }
      }
      if (url === '/api/prevention/requests') {
        return {
          data: {
            items: [
              {
                id: 99,
                target_ip: '203.0.113.55',
                threat_severity: 'CRITICAL',
                model_confidence: 0.95,
                proposed_action: 'BLOCK_IP',
                reason: 'Confirmed DDoS source',
                duration_minutes: 60,
                status: 'PENDING_APPROVAL',
                requested_by_username: 'analyst',
                verified: false,
              },
            ],
          },
        }
      }
      if (url === '/api/prevention/history') {
        return { data: { items: [], events: [] } }
      }
      if (url === '/api/prevention/rules') {
        return { data: { items: [] } }
      }
      return { data: {} }
    })
    const postSpy = vi.spyOn(api, 'post').mockResolvedValue({
      data: { id: 99, target_ip: '203.0.113.55', status: 'VERIFIED', verified: true },
    })

    renderWithProviders(<Prevention />)
    await waitFor(() => {
      expect(screen.getByText('203.0.113.55')).toBeTruthy()
      expect(screen.getByRole('button', { name: /approve/i })).toBeTruthy()
    })

    fireEvent.click(screen.getByRole('button', { name: /approve/i }))
    await waitFor(() => {
      expect(postSpy).toHaveBeenCalledWith('/api/prevention/requests/99/approve', { confirmed: true })
    })
  })
})
