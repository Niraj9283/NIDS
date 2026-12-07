import React, { useMemo, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Activity, AlertTriangle, HelpCircle, ShieldAlert } from 'lucide-react'
import { api } from '../services/api'
import { formatTimestamp } from '../utils/formatters'
import { PageHeader } from '../components/common/PageHeader'
import { MetricCard } from '../components/common/MetricCard'
import { FilterDropdown, SearchBar } from '../components/common/Controls'
import { DataTable } from '../components/tables/DataTable'
import { DetailDrawer } from '../components/common/DetailDrawer'
import { EmptyState } from '../components/common/EmptyState'
import { LoadingSkeleton } from '../components/common/LoadingSkeleton'
import { PredictionBadge, SeverityBadge } from '../components/common/SeverityBadge'
import { ChartContainer } from '../components/charts/ChartContainer'
import { DistributionBarChart } from '../components/charts/TrafficCharts'
import { ShapExplanationPanel } from '../components/security/ShapExplanationPanel'
import type { DetectionRecord } from '../types'

export const UnknownThreats: React.FC = () => {
  const [severity, setSeverity] = useState('')
  const [sourceIp, setSourceIp] = useState('')
  const [protocol, setProtocol] = useState('')
  const [minAnomaly, setMinAnomaly] = useState('0.5')
  const [selected, setSelected] = useState<DetectionRecord | null>(null)

  const q = useQuery({
    queryKey: ['unknown-threats', severity, sourceIp, protocol, minAnomaly],
    queryFn: async () => {
      const params = new URLSearchParams({ page: '1', page_size: '50' })
      if (severity) params.set('severity', severity)
      if (sourceIp.trim()) params.set('source_ip', sourceIp.trim())
      if (protocol) params.set('protocol', protocol)
      if (minAnomaly) params.set('min_anomaly_score', minAnomaly)
      return (await api.get<{ total: number; items: DetectionRecord[] }>(`/api/detection/unknown-threats?${params}`)).data
    },
  })

  const items = q.data?.items || []

  // Anomaly score histogram buckets from real records
  const anomalyHistogram = useMemo(() => {
    const buckets = [
      { name: '0.0–0.25', value: 0 },
      { name: '0.25–0.50', value: 0 },
      { name: '0.50–0.75', value: 0 },
      { name: '0.75–1.00', value: 0 },
    ]
    for (const r of items) {
      const s = r.anomaly_score || 0
      if (s < 0.25) buckets[0].value += 1
      else if (s < 0.5) buckets[1].value += 1
      else if (s < 0.75) buckets[2].value += 1
      else buckets[3].value += 1
    }
    return buckets
  }, [items])

  const distinctSources = new Set(items.map((i) => i.source_ip)).size
  const unknownOnly = items.filter((i) => i.detection_category === 'SUSPICIOUS_UNKNOWN').length

  return (
    <div className="space-y-5">
      <PageHeader
        title="Unknown & Previously Unseen Threats"
        subtitle="Corroborated anomalous traffic combining Autoencoder reconstruction error, Isolation Forest scoring, and classifier uncertainty"
      />

      <div className="bg-[#111318] border border-[#232732] rounded-lg px-4 py-2.5 text-[12px] text-[#9CA3AF]">
        Note: An elevated anomaly score indicates deviation from learned normal baselines, not automatically a confirmed cyberattack. Events are categorized into <span className="text-[#FCD34D] font-medium">SUSPICIOUS_UNKNOWN</span> only when corroborated by multiple signals.
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3.5">
        <MetricCard label="Anomalous Flows" value={q.data?.total ?? 0} icon={HelpCircle} tone="warning" loading={q.isLoading} />
        <MetricCard label="Suspicious Unknown" value={unknownOnly} description="Uncatalogued deviations" icon={AlertTriangle} tone="high" loading={q.isLoading} />
        <MetricCard label="Distinct Sources" value={distinctSources} icon={Activity} tone="cyan" loading={q.isLoading} />
        <MetricCard
          label="High/Critical Anomalies"
          value={items.filter((i) => i.severity === 'HIGH' || i.severity === 'CRITICAL').length}
          icon={ShieldAlert}
          tone="critical"
          loading={q.isLoading}
        />
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <ChartContainer title="Anomaly Score Distribution" subtitle="Autoencoder reconstruction score buckets">
          {items.length > 0 ? (
            <DistributionBarChart data={anomalyHistogram} color="#FBBF24" />
          ) : (
            <EmptyState title="No Anomaly Scores" message="Anomalous flows will populate this score distribution." />
          )}
        </ChartContainer>

        <div className="lg:col-span-2 space-y-3">
          <div className="soc-card p-3 flex flex-wrap gap-2.5">
            <SearchBar value={sourceIp} onChange={setSourceIp} placeholder="Filter exact Source IP..." className="flex-1 min-w-[180px]" />
            <FilterDropdown
              value={severity}
              onChange={setSeverity}
              options={[
                { label: 'All Severities', value: '' },
                { label: 'CRITICAL', value: 'CRITICAL' },
                { label: 'HIGH', value: 'HIGH' },
                { label: 'MEDIUM', value: 'MEDIUM' },
                { label: 'LOW', value: 'LOW' },
              ]}
            />
            <FilterDropdown
              value={protocol}
              onChange={setProtocol}
              options={[
                { label: 'All Protocols', value: '' },
                { label: 'TCP', value: 'TCP' },
                { label: 'UDP', value: 'UDP' },
                { label: 'ICMP', value: 'ICMP' },
              ]}
            />
            <FilterDropdown
              value={minAnomaly}
              onChange={setMinAnomaly}
              options={[
                { label: 'All Anomaly Scores', value: '0' },
                { label: 'Score ≥ 0.50', value: '0.5' },
                { label: 'Score ≥ 0.70', value: '0.7' },
              ]}
            />
          </div>

          {q.isLoading ? (
            <LoadingSkeleton rows={5} />
          ) : items.length > 0 ? (
            <DataTable
              compact
              rows={items}
              rowKey={(r) => r.id ?? `${r.source_ip}-${r.detected_at}`}
              onRowClick={(r) => setSelected(r)}
              columns={[
                { key: 'time', header: 'Detected', render: (r) => <span className="text-[12px] text-[#9CA3AF]">{formatTimestamp(r.detected_at)}</span> },
                { key: 'src', header: 'Source → Destination', render: (r) => <span className="font-mono text-[12px]">{r.source_ip} → {r.destination_ip}:{r.destination_port}</span> },
                { key: 'ae', header: 'AE', render: (r) => <span className="font-mono text-[12px] text-[#FCD34D]">{r.anomaly_score.toFixed(3)}</span> },
                { key: 'if', header: 'IForest', render: (r) => <span className="font-mono text-[12px]">{(r.isolation_forest_score ?? 0).toFixed(3)}</span> },
                { key: 'unc', header: 'Uncertainty', render: (r) => <span className="font-mono text-[12px]">{((r.uncertainty ?? 0) * 100).toFixed(0)}%</span> },
                { key: 'pred', header: 'Stage', render: (r) => <PredictionBadge prediction={r.detection_category || r.prediction} /> },
                { key: 'sev', header: 'Severity', render: (r) => <SeverityBadge severity={r.severity} /> },
              ]}
            />
          ) : (
            <EmptyState
              title="No Unknown Threats Found"
              message="Flows showing corroborated deviation from learned baselines will appear here."
            />
          )}
        </div>
      </div>

      <DetailDrawer
        open={selected !== null}
        onClose={() => setSelected(null)}
        title={selected ? `Unknown Threat Evidence — ${selected.source_ip}` : ''}
        subtitle={selected ? `${selected.detection_category || selected.prediction} • ${selected.protocol}:${selected.destination_port}` : ''}
      >
        {selected && (
          <div className="space-y-4 text-[12px]">
            <div className="grid grid-cols-3 gap-2.5">
              <div className="bg-[#15181E] border border-[#232732] p-3 rounded-md">
                <div className="text-[#6B7280]">Autoencoder</div>
                <div className="font-mono text-[15px] font-semibold text-[#FCD34D] mt-0.5">{selected.anomaly_score.toFixed(4)}</div>
              </div>
              <div className="bg-[#15181E] border border-[#232732] p-3 rounded-md">
                <div className="text-[#6B7280]">Isolation Forest</div>
                <div className="font-mono text-[15px] font-semibold text-[#2DD4BF] mt-0.5">{(selected.isolation_forest_score ?? 0).toFixed(4)}</div>
              </div>
              <div className="bg-[#15181E] border border-[#232732] p-3 rounded-md">
                <div className="text-[#6B7280]">Uncertainty</div>
                <div className="font-mono text-[15px] font-semibold text-[#ECEEF2] mt-0.5">{((selected.uncertainty ?? 0) * 100).toFixed(1)}%</div>
              </div>
            </div>
            <ShapExplanationPanel explanation={selected.explanation} />
          </div>
        )}
      </DetailDrawer>
    </div>
  )
}
