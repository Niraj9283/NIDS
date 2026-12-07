import React, { useMemo, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Activity, Globe, Network, Waves } from 'lucide-react'
import { api } from '../services/api'
import { formatTimestamp } from '../utils/formatters'
import { PageHeader } from '../components/common/PageHeader'
import { MetricCard } from '../components/common/MetricCard'
import { SearchBar, TimeRangeSelector } from '../components/common/Controls'
import { ChartContainer } from '../components/charts/ChartContainer'
import { DistributionPieChart } from '../components/charts/TrafficCharts'
import { DataTable } from '../components/tables/DataTable'
import { EmptyState } from '../components/common/EmptyState'

interface WindowSummary {
  window: string
  total_flows: number
  unique_source_ips: number
  unique_destination_ips: number
  unique_destination_ports: number
  failed_connection_patterns: number
  suspicious_flows: number
  avg_packet_rate: number
  protocol_distribution: Record<string, number>
}

export const BehaviourAnalysis: React.FC = () => {
  const [windowKey, setWindowKey] = useState('1m')
  const [hostSearch, setHostSearch] = useState('')

  const ovQ = useQuery({
    queryKey: ['behaviour-overview', windowKey],
    queryFn: async () =>
      (
        await api.get<{
          selected_window: WindowSummary
          recent_drift_warnings: Array<{
            id: number
            metric_name: string
            baseline_mean: number
            recent_mean: number
            z_score: number
            message: string
            detected_at: string
          }>
        }>(`/api/behaviour/overview?window=${windowKey}`)
      ).data,
    refetchInterval: 8000,
  })

  const hostsQ = useQuery({
    queryKey: ['behaviour-hosts'],
    queryFn: async () =>
      (
        await api.get<{
          persisted_baselines: Array<{
            host_ip: string
            avg_packet_rate: number
            avg_byte_rate: number
            unique_ports_seen: number
            flow_count: number
            deviation_flags: string[]
            updated_at: string
          }>
        }>('/api/behaviour/hosts')
      ).data,
    refetchInterval: 10000,
  })

  const w = ovQ.data?.selected_window
  const protoData = Object.entries(w?.protocol_distribution || {}).map(([name, value]) => ({ name, value }))

  const filteredHosts = useMemo(() => {
    const list = hostsQ.data?.persisted_baselines || []
    if (!hostSearch.trim()) return list
    return list.filter((h) => h.host_ip.toLowerCase().includes(hostSearch.trim().toLowerCase()))
  }, [hostsQ.data, hostSearch])

  return (
    <div className="space-y-5">
      <PageHeader
        title="Behavioural Traffic & Drift Analysis"
        subtitle="Multi-window per-host baseline profiling and ADWIN concept-drift monitoring"
        actions={
          <TimeRangeSelector
            value={windowKey}
            onChange={setWindowKey}
            options={[
              { label: '10s', value: '10s' },
              { label: '30s', value: '30s' },
              { label: '1m', value: '1m' },
              { label: '5m', value: '5m' },
            ]}
          />
        }
      />

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3.5">
        <MetricCard label={`Window Flows (${windowKey})`} value={w?.total_flows ?? 0} icon={Waves} tone="accent" />
        <MetricCard label="Source / Dest Diversity" value={`${w?.unique_source_ips ?? 0} / ${w?.unique_destination_ips ?? 0}`} icon={Globe} tone="cyan" />
        <MetricCard label="Unique Dest Ports" value={w?.unique_destination_ports ?? 0} icon={Network} tone="accent" />
        <MetricCard label="Failed / SYN-RST Patterns" value={w?.failed_connection_patterns ?? 0} icon={Activity} tone="warning" />
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <ChartContainer title="Window Protocol Distribution" subtitle={`Active traffic in ${windowKey} window`}>
          {protoData.length > 0 ? (
            <DistributionPieChart data={protoData} />
          ) : (
            <EmptyState title="No Window Traffic" message="Flows observed within the active window appear here." />
          )}
        </ChartContainer>

        <div className="lg:col-span-2 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-[14px] font-semibold text-[#ECEEF2]">Host Behavioural Baselines</h2>
            <SearchBar value={hostSearch} onChange={setHostSearch} placeholder="Filter host IP..." className="w-56" />
          </div>

          {filteredHosts.length > 0 ? (
            <DataTable
              compact
              rows={filteredHosts}
              rowKey={(h) => h.host_ip}
              columns={[
                { key: 'ip', header: 'Host IP', render: (h) => <span className="font-mono text-[12px]">{h.host_ip}</span> },
                { key: 'cnt', header: 'Flows', render: (h) => <span className="font-mono text-[12px]">{h.flow_count}</span> },
                { key: 'rate', header: 'Baseline Pkt/s', render: (h) => <span className="font-mono text-[12px]">{h.avg_packet_rate.toFixed(1)}</span> },
                { key: 'ports', header: 'Unique Ports', render: (h) => <span className="font-mono text-[12px]">{h.unique_ports_seen}</span> },
                {
                  key: 'dev',
                  header: 'Baseline Status',
                  render: (h) =>
                    h.deviation_flags.length > 0 ? (
                      <span className="text-[12px] text-[#FCD34D]">{h.deviation_flags.join('; ')}</span>
                    ) : (
                      <span className="text-[12px] text-[#6EE7B7]">Within baseline</span>
                    ),
                },
              ]}
            />
          ) : (
            <EmptyState title="No Host Baselines" message="Host baselines build automatically as flows are analyzed." />
          )}
        </div>
      </div>

      <div className="soc-card p-4 space-y-3">
        <div>
          <h2 className="text-[14px] font-semibold text-[#ECEEF2]">ADWIN Concept Drift Warnings</h2>
          <p className="text-[11px] text-[#6B7280]">
            Distribution shifts are tracked independently and do not automatically indicate a cyberattack.
          </p>
        </div>
        {ovQ.data && ovQ.data.recent_drift_warnings.length > 0 ? (
          <div className="space-y-2">
            {ovQ.data.recent_drift_warnings.map((d) => (
              <div
                key={d.id}
                className="flex flex-wrap items-center justify-between gap-2 px-3 py-2.5 rounded-md bg-[#FBBF24]/10 border border-[#FBBF24]/30 text-[12px]"
              >
                <span className="text-[#FCD34D]">{d.message}</span>
                <span className="text-[#9CA3AF] text-[11px]">{formatTimestamp(d.detected_at)}</span>
              </div>
            ))}
          </div>
        ) : (
          <EmptyState title="No Concept Drift Warnings" message="Traffic and anomaly distributions are within baseline bounds." />
        )}
      </div>
    </div>
  )
}
