import React, { useCallback, useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { useNavigate } from 'react-router-dom'
import {
  Activity,
  AlertTriangle,
  FolderKanban,
  Network,
  RefreshCw,
  ShieldAlert,
  ShieldBan,
} from 'lucide-react'
import { api, extractErrorMessage } from '../services/api'
import { useWebSocket } from '../hooks/useWebSocket'
import { formatTimestamp } from '../utils/formatters'
import { PageHeader } from '../components/common/PageHeader'
import { MetricCard } from '../components/common/MetricCard'
import { TimeRangeSelector } from '../components/common/Controls'
import { DetailDrawer } from '../components/common/DetailDrawer'
import { EmptyState, ErrorBanner } from '../components/common/EmptyState'
import { LoadingSkeleton } from '../components/common/LoadingSkeleton'
import {
  LiveStatusIndicator,
  PredictionBadge,
  SeverityBadge,
  StatusBadge,
} from '../components/common/SeverityBadge'
import { ChartContainer } from '../components/charts/ChartContainer'
import {
  DistributionBarChart,
  DistributionPieChart,
  TrafficTimeSeriesChart,
} from '../components/charts/TrafficCharts'
import { DataTable } from '../components/tables/DataTable'
import { ShapExplanationPanel } from '../components/security/ShapExplanationPanel'
import type { DashboardOverview, DetectionRecord, IncidentItem, ModelStatusItem } from '../types'

const TIME_OPTIONS = [
  { label: '1m', value: '1' },
  { label: '5m', value: '5' },
  { label: '15m', value: '15' },
  { label: '1h', value: '60' },
  { label: '24h', value: '1440' },
]

export const Dashboard: React.FC = () => {
  const queryClient = useQueryClient()
  const navigate = useNavigate()
  const [timeRangeLabel, setTimeRangeLabel] = useState('24h')
  const [minutesParam, setMinutesParam] = useState('1440')
  const [selectedEvent, setSelectedEvent] = useState<DetectionRecord | null>(null)

  const overviewQ = useQuery({
    queryKey: ['dashboard-overview'],
    queryFn: async () => (await api.get<DashboardOverview>('/api/dashboard/overview')).data,
    refetchInterval: 10000,
  })

  const trafficQ = useQuery({
    queryKey: ['dashboard-traffic', minutesParam],
    queryFn: async () =>
      (
        await api.get<{
          series: Array<{ timestamp: string; benign: number; suspicious: number; malicious: number }>
        }>(`/api/dashboard/traffic?minutes=${minutesParam}`)
      ).data,
  })

  const distQ = useQuery({
    queryKey: ['dashboard-dist'],
    queryFn: async () =>
      (
        await api.get<{
          attack_distribution: Array<{ name: string; value: number }>
          severity_distribution: Array<{ name: string; value: number }>
          protocol_distribution: Array<{ name: string; value: number }>
          top_suspicious_ips: Array<{ source_ip: string; events: number; max_risk: number }>
        }>('/api/dashboard/threat-distribution')
      ).data,
  })

  const eventsQ = useQuery({
    queryKey: ['dashboard-recent-detections'],
    queryFn: async () =>
      (await api.get<{ items: DetectionRecord[] }>('/api/detection/history?page=1&page_size=8')).data.items,
  })

  const incidentsQ = useQuery({
    queryKey: ['dashboard-active-incidents'],
    queryFn: async () =>
      (await api.get<{ items: IncidentItem[] }>('/api/incidents?page=1&page_size=5')).data.items,
  })

  const modelsQ = useQuery({
    queryKey: ['dashboard-models'],
    queryFn: async () => (await api.get<{ models: ModelStatusItem[] }>('/api/models')).data.models,
  })

  const monStatusQ = useQuery({
    queryKey: ['dashboard-mon-status'],
    queryFn: async () =>
      (await api.get<{ queue_utilization?: number; packets_received?: number; active_flows?: number }>('/api/monitoring/status')).data,
  })

  const prevStatusQ = useQuery({
    queryKey: ['dashboard-prev-status'],
    queryFn: async () =>
      (await api.get<{ ips_mode: string; emergency_disabled: boolean; pending_approvals?: number }>('/api/prevention/status')).data,
  })

  const refreshAll = useCallback(() => {
    queryClient.invalidateQueries({ queryKey: ['dashboard-overview'] })
    queryClient.invalidateQueries({ queryKey: ['dashboard-traffic'] })
    queryClient.invalidateQueries({ queryKey: ['dashboard-dist'] })
    queryClient.invalidateQueries({ queryKey: ['dashboard-recent-detections'] })
    queryClient.invalidateQueries({ queryKey: ['dashboard-active-incidents'] })
  }, [queryClient])

  useWebSocket('dashboard', refreshAll, true)

  const ov = overviewQ.data
  const totalThreats = ov ? ov.detected_intrusions + ov.suspicious_connections : 0

  // Build real threat-category breakdown (Benign vs Known Attacks vs Suspicious Unknown)
  const threatDonutData = ov
    ? [
        {
          name: 'Benign',
          value: Math.max(0, ov.total_network_flows - totalThreats),
        },
        { name: 'Known Attacks', value: ov.detected_intrusions },
        { name: 'Suspicious Unknown', value: ov.unknown_threats },
      ].filter((d) => d.value > 0)
    : []

  return (
    <div className="space-y-5">
      <PageHeader
        title="Security Operations Center"
        subtitle="Real-time network security monitoring and threat intelligence."
        meta={
          ov && (
            <div className="flex flex-wrap items-center gap-2">
              <LiveStatusIndicator status={ov.monitoring_status} mode={ov.monitoring_mode} />
              {ov.active_interface && (
                <span className="text-[11px] font-mono px-2 py-0.5 rounded bg-[#1C2028] border border-[#2F3543] text-[#9CA3AF]">
                  {ov.active_interface}
                </span>
              )}
              {ov.is_synthetic_sample_active && (
                <span className="text-[11px] font-medium px-2.5 py-0.5 rounded-full bg-[#FBBF24]/15 border border-[#FBBF24]/30 text-[#FCD34D]">
                  Sample Replay Active
                </span>
              )}
            </div>
          )
        }
        actions={
          <div className="flex items-center gap-2">
            <span className="text-[11px] text-[#6B7280] hidden sm:inline">
              Updated {formatTimestamp(new Date().toISOString())}
            </span>
            <button onClick={refreshAll} className="soc-btn-secondary">
              <RefreshCw className="w-3.5 h-3.5" /> Refresh
            </button>
          </div>
        }
      />

      {overviewQ.isError && (
        <ErrorBanner
          message={extractErrorMessage(overviewQ.error, 'Failed to load SOC overview')}
          onRetry={refreshAll}
        />
      )}

      {/* 6 Compact KPIs */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6 gap-3.5">
        <MetricCard
          label="Total Packets"
          value={ov ? ov.total_packets_captured.toLocaleString() : '—'}
          description="Captured across sessions"
          icon={Activity}
          tone="cyan"
          loading={overviewQ.isLoading}
        />
        <MetricCard
          label="Active Network Flows"
          value={ov ? ov.total_network_flows.toLocaleString() : '—'}
          description={ov?.active_interface ? `NIC: ${ov.active_interface}` : 'Persisted flows'}
          icon={Network}
          tone="accent"
          loading={overviewQ.isLoading}
        />
        <MetricCard
          label="Total Threats"
          value={ov ? totalThreats.toLocaleString() : '—'}
          description={ov ? `${ov.detected_intrusions} malicious, ${ov.suspicious_connections} suspicious` : undefined}
          icon={ShieldAlert}
          tone="high"
          loading={overviewQ.isLoading}
        />
        <MetricCard
          label="Critical Alerts"
          value={ov ? ov.critical_alerts.toLocaleString() : '—'}
          description={ov ? `${ov.open_alerts} open alerts total` : undefined}
          icon={AlertTriangle}
          tone="critical"
          loading={overviewQ.isLoading}
        />
        <MetricCard
          label="Active Incidents"
          value={ov ? ov.active_incidents.toLocaleString() : '—'}
          description="Open SOC investigations"
          icon={FolderKanban}
          tone="warning"
          loading={overviewQ.isLoading}
        />
        <MetricCard
          label="Blocked IPs"
          value={ov ? ov.active_blocked_ips.toLocaleString() : '—'}
          description="Active IPS rules"
          icon={ShieldBan}
          tone="success"
          loading={overviewQ.isLoading}
        />
      </div>

      {/* Telemetry Strip: Unknown Threats, Suspicious Hosts, Queue Utilization, Prevention Mode */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 text-[12px]">
        <div className="soc-card px-3.5 py-2.5 flex items-center justify-between">
          <span className="text-[#9CA3AF]">Unknown Threats</span>
          <span className="font-mono font-semibold text-[#FCD34D]">{ov ? ov.unknown_threats : '—'}</span>
        </div>
        <div className="soc-card px-3.5 py-2.5 flex items-center justify-between">
          <span className="text-[#9CA3AF]">Suspicious Hosts</span>
          <span className="font-mono font-semibold text-[#FDA4AF]">
            {distQ.data ? distQ.data.top_suspicious_ips.length : '—'}
          </span>
        </div>
        <div className="soc-card px-3.5 py-2.5 flex items-center justify-between">
          <span className="text-[#9CA3AF]">Queue Utilization</span>
          <span className="font-mono font-semibold text-[#2DD4BF]">
            {monStatusQ.data?.queue_utilization != null ? `${monStatusQ.data.queue_utilization.toFixed(1)}%` : '0.0%'}
          </span>
        </div>
        <div className="soc-card px-3.5 py-2.5 flex items-center justify-between">
          <span className="text-[#9CA3AF]">Prevention Mode</span>
          <span className="font-mono font-semibold text-[#ECEEF2]">
            {prevStatusQ.data?.emergency_disabled ? 'KILL SWITCH' : prevStatusQ.data?.ips_mode || 'DETECTION_ONLY'}
          </span>
        </div>
      </div>

      {/* Main Network Activity + Threat & Severity Charts */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-4">
        <ChartContainer
          className="xl:col-span-2"
          title="Network Activity & Threat Timeline"
          subtitle="Flow classification volume over selected window"
          actions={
            <TimeRangeSelector
              value={timeRangeLabel}
              onChange={(lbl) => {
                setTimeRangeLabel(lbl)
                const found = TIME_OPTIONS.find((o) => o.label === lbl)
                if (found) setMinutesParam(found.value)
              }}
              options={TIME_OPTIONS.map((o) => ({ label: o.label, value: o.label }))}
            />
          }
        >
          {trafficQ.isLoading ? (
            <LoadingSkeleton rows={4} height="h-12" />
          ) : trafficQ.data && trafficQ.data.series.length > 0 ? (
            <TrafficTimeSeriesChart data={trafficQ.data.series} />
          ) : (
            <EmptyState
              title="No Traffic Telemetry Recorded"
              message="Start live monitoring or analyze a CSV capture in Threat Detection to stream flow metrics."
            />
          )}
        </ChartContainer>

        <ChartContainer title="Threat Classification Share" subtitle="Benign vs Known vs Unknown">
          {threatDonutData.length > 0 ? (
            <DistributionPieChart data={threatDonutData} />
          ) : (
            <EmptyState
              title="No Classified Flows"
              message="Analyzed flows will populate the classification breakdown."
            />
          )}
        </ChartContainer>
      </div>

      {/* Severity + Attack Categories + Model Health */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <ChartContainer title="Severity Distribution" subtitle="Detected events by severity tier">
          {distQ.data && distQ.data.severity_distribution.length > 0 ? (
            <DistributionBarChart data={distQ.data.severity_distribution} colorBySeverity />
          ) : (
            <EmptyState title="No Severity Data" message="Run detections to view severity breakdown." />
          )}
        </ChartContainer>

        <ChartContainer title="Attack Category Breakdown" subtitle="Classified threat families">
          {distQ.data && distQ.data.attack_distribution.length > 0 ? (
            <DistributionBarChart data={distQ.data.attack_distribution} color="#FB923C" />
          ) : (
            <EmptyState title="No Known Attacks" message="No attack families have been triggered yet." />
          )}
        </ChartContainer>

        <div className="soc-card p-4 space-y-3">
          <div className="flex items-center justify-between">
            <div>
              <h2 className="text-[13px] font-semibold text-[#ECEEF2]">AI Detection Engine Health</h2>
              <p className="text-[11px] text-[#6B7280]">Artifact &amp; runtime availability</p>
            </div>
            <button onClick={() => navigate('/models')} className="text-[11px] text-[#A5B4FC] hover:underline">
              Analytics →
            </button>
          </div>
          <div className="space-y-2">
            {(modelsQ.data || []).map((m) => (
              <div
                key={m.model_name}
                className="flex items-center justify-between px-3 py-2 rounded-md bg-[#111318] border border-[#232732] text-[12px]"
              >
                <span className="font-mono text-[#ECEEF2]">{m.model_name}</span>
                <div className="flex items-center gap-2.5">
                  {m.metrics && (
                    <span className="text-[11px] font-mono text-[#9CA3AF]">
                      {(m.metrics.accuracy * 100).toFixed(1)}%
                    </span>
                  )}
                  <StatusBadge status={m.status === 'TRAINED' ? 'AVAILABLE' : 'NOT_TRAINED'} />
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Protocol Distribution & Host Activity */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <ChartContainer title="Protocol Distribution" subtitle="Observed network flow protocols">
          {distQ.data && distQ.data.protocol_distribution.length > 0 ? (
            <DistributionBarChart data={distQ.data.protocol_distribution} color="#2DD4BF" />
          ) : (
            <EmptyState title="No Protocol Data" message="Captured or replayed flows will populate protocol distribution." />
          )}
        </ChartContainer>

        <ChartContainer title="Top Suspicious Host Activity" subtitle="Source IPs ranked by threat events">
          {distQ.data && distQ.data.top_suspicious_ips.length > 0 ? (
            <DistributionBarChart
              data={distQ.data.top_suspicious_ips.slice(0, 8).map((h) => ({ name: h.source_ip, value: h.events }))}
              color="#F43F5E"
            />
          ) : (
            <EmptyState title="No Suspicious Hosts" message="No hosts with elevated threat activity recorded." />
          )}
        </ChartContainer>
      </div>

      {/* Recent Security Events & Active Incidents */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-4">
        <div className="xl:col-span-2 space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-[14px] font-semibold text-[#ECEEF2]">Recent Security Events</h2>
            <button onClick={() => navigate('/logs')} className="text-[12px] text-[#A5B4FC] hover:underline">
              View all logs →
            </button>
          </div>
          {eventsQ.data && eventsQ.data.length > 0 ? (
            <DataTable
              compact
              rows={eventsQ.data}
              rowKey={(r) => r.id ?? `${r.source_ip}-${r.detected_at}`}
              onRowClick={(r) => setSelectedEvent(r)}
              columns={[
                { key: 'time', header: 'Time', render: (r) => <span className="text-[12px] text-[#9CA3AF]">{formatTimestamp(r.detected_at)}</span> },
                { key: 'src', header: 'Source', render: (r) => <span className="font-mono text-[12px]">{r.source_ip}</span> },
                { key: 'dst', header: 'Destination', render: (r) => <span className="font-mono text-[12px]">{r.destination_ip}:{r.destination_port}</span> },
                { key: 'det', header: 'Detection', render: (r) => <span className="text-[12px]">{r.attack_category}</span> },
                { key: 'sev', header: 'Severity', render: (r) => <SeverityBadge severity={r.severity} /> },
                { key: 'risk', header: 'Risk', render: (r) => <span className="font-mono font-semibold text-[12px]">{r.risk_score}</span> },
                { key: 'status', header: 'Status', render: (r) => <PredictionBadge prediction={r.prediction} /> },
              ]}
            />
          ) : (
            <EmptyState title="No Security Events" message="Detections from live monitoring or offline CSV analysis appear here." />
          )}
        </div>

        <div className="space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-[14px] font-semibold text-[#ECEEF2]">Active Incidents</h2>
            <button onClick={() => navigate('/incidents')} className="text-[12px] text-[#A5B4FC] hover:underline">
              Manage →
            </button>
          </div>
          <div className="soc-card p-3 space-y-2">
            {incidentsQ.data && incidentsQ.data.length > 0 ? (
              incidentsQ.data.map((inc) => (
                <button
                  key={inc.id}
                  onClick={() => navigate('/incidents')}
                  className="w-full text-left p-2.5 rounded-md bg-[#111318] hover:bg-[#1C2028] border border-[#232732] transition-colors space-y-1"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-[11px] text-[#2DD4BF]">{inc.incident_code}</span>
                    <SeverityBadge severity={inc.severity} />
                  </div>
                  <div className="text-[12px] font-medium text-[#ECEEF2] truncate">{inc.title}</div>
                  <div className="flex items-center justify-between text-[11px] text-[#6B7280]">
                    <span>{inc.status}</span>
                    <span>{formatTimestamp(inc.created_at)}</span>
                  </div>
                </button>
              ))
            ) : (
              <EmptyState title="No Open Incidents" message="Correlated high-risk alerts create SOC incidents here." />
            )}
          </div>
        </div>
      </div>

      {/* Event Detail Slide-over Drawer */}
      <DetailDrawer
        open={selectedEvent !== null}
        onClose={() => setSelectedEvent(null)}
        title={selectedEvent ? `${selectedEvent.attack_category} — ${selectedEvent.source_ip}` : ''}
        subtitle={selectedEvent ? `${selectedEvent.protocol} → ${selectedEvent.destination_ip}:${selectedEvent.destination_port}` : ''}
      >
        {selectedEvent && (
          <div className="space-y-4 text-[12px]">
            <div className="grid grid-cols-3 gap-2.5">
              <div className="bg-[#15181E] border border-[#232732] p-3 rounded-md">
                <div className="text-[#6B7280]">Severity</div>
                <div className="mt-1"><SeverityBadge severity={selectedEvent.severity} /></div>
              </div>
              <div className="bg-[#15181E] border border-[#232732] p-3 rounded-md">
                <div className="text-[#6B7280]">Risk Score</div>
                <div className="text-[16px] font-semibold text-[#ECEEF2] mt-0.5 tabular-nums">
                  {selectedEvent.risk_score} / 100
                </div>
              </div>
              <div className="bg-[#15181E] border border-[#232732] p-3 rounded-md">
                <div className="text-[#6B7280]">Confidence</div>
                <div className="text-[16px] font-semibold text-[#2DD4BF] mt-0.5 tabular-nums">
                  {(selectedEvent.confidence * 100).toFixed(1)}%
                </div>
              </div>
            </div>

            <div className="bg-[#15181E] border border-[#232732] p-3 rounded-md">
              <div className="text-[#6B7280] mb-1">Recommended Action</div>
              <div className="text-[#ECEEF2]">{selectedEvent.recommended_action}</div>
            </div>

            <ShapExplanationPanel explanation={selectedEvent.explanation} />
          </div>
        )}
      </DetailDrawer>
    </div>
  )
}
