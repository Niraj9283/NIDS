import React, { useMemo, useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { Activity, AlertTriangle, Compass, HelpCircle, Layers, ShieldAlert } from 'lucide-react'
import {
  CartesianGrid,
  ResponsiveContainer,
  Scatter,
  ScatterChart,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import { api, extractErrorMessage } from '../services/api'
import { useAuth } from '../context/AuthContext'
import { useToast } from '../components/common/ToastContext'
import { formatTimestamp } from '../utils/formatters'
import { PageHeader } from '../components/common/PageHeader'
import { MetricCard } from '../components/common/MetricCard'
import { FilterDropdown, SearchBar } from '../components/common/Controls'
import { DataTable } from '../components/tables/DataTable'
import { DetailDrawer } from '../components/common/DetailDrawer'
import { EmptyState, ErrorBanner } from '../components/common/EmptyState'
import { LoadingSkeleton } from '../components/common/LoadingSkeleton'
import { PredictionBadge, SeverityBadge, StatusBadge } from '../components/common/SeverityBadge'
import { ChartContainer } from '../components/charts/ChartContainer'
import { DistributionBarChart } from '../components/charts/TrafficCharts'
import { ShapExplanationPanel } from '../components/security/ShapExplanationPanel'
import type { DetectionRecord } from '../types'

interface ClusterSummary {
  id: number
  cluster_code: string
  algorithm: string
  first_observed_at?: string | null
  last_observed_at?: string | null
  flow_count: number
  unique_source_ips: string[]
  unique_destination_ips: string[]
  common_protocols: Record<string, number>
  novelty_score: number
  anomaly_evidence: {
    mean_ae_score?: number
    mean_iforest_score?: number
    mean_uncertainty?: number
    pattern_summary?: string
  }
  related_alerts: number[]
  visualization: Array<{ x: number; y: number; source_ip?: string; novelty_score?: number }>
  investigation_status: string
}

interface ClusterDetail extends ClusterSummary {
  flows: Array<{
    id: number
    source_ip: string
    destination_ip: string
    destination_port: number
    protocol: string
    detection_category: string
    anomaly_score: number
    isolation_forest_score: number
    uncertainty: number
    risk_score: number
    severity: string
    detected_at?: string | null
  }>
  related_incidents: Array<{ id: number; incident_code: string; title: string; severity: string; status: string }>
  feedback: Array<{ id: number; analyst_username: string; label: string; notes?: string | null; created_at?: string | null }>
}

interface DiscoveryOverview {
  total_clusters: number
  new_patterns_count: number
  novelty_distribution: Array<{ name: string; value: number }>
  clusters: ClusterSummary[]
}

const FEEDBACK_LABELS = [
  { value: 'CONFIRMED_SUSPICIOUS', label: 'Confirmed suspicious' },
  { value: 'BENIGN_BEHAVIOUR', label: 'Benign behaviour' },
  { value: 'KNOWN_ATTACK', label: 'Known attack' },
  { value: 'FALSE_POSITIVE', label: 'False positive' },
  { value: 'REQUIRES_INVESTIGATION', label: 'Requires investigation' },
]

export const UnknownThreats: React.FC = () => {
  const { isAnalystOrAdmin } = useAuth()
  const { notify } = useToast()
  const queryClient = useQueryClient()

  const [severity, setSeverity] = useState('')
  const [sourceIp, setSourceIp] = useState('')
  const [protocol, setProtocol] = useState('')
  const [minAnomaly, setMinAnomaly] = useState('0.5')
  const [selectedFlow, setSelectedFlow] = useState<DetectionRecord | null>(null)
  const [selectedClusterId, setSelectedClusterId] = useState<number | null>(null)
  const [feedbackLabel, setFeedbackLabel] = useState('CONFIRMED_SUSPICIOUS')
  const [feedbackNotes, setFeedbackNotes] = useState('')
  const [discovering, setDiscovering] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const overviewQ = useQuery({
    queryKey: ['unknown-discovery-overview'],
    queryFn: async () => (await api.get<DiscoveryOverview>('/api/unknown-threats/overview')).data,
  })

  const clusterDetailQ = useQuery({
    queryKey: ['unknown-cluster-detail', selectedClusterId],
    enabled: selectedClusterId !== null,
    queryFn: async () => (await api.get<ClusterDetail>(`/api/unknown-threats/clusters/${selectedClusterId}`)).data,
  })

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

  const runClustering = async () => {
    setDiscovering(true)
    setError(null)
    try {
      const res = await api.post<{ discovered_count: number }>('/api/unknown-threats/discover')
      notify({
        type: 'success',
        title: 'Discovery Complete',
        message: `Identified ${res.data.discovered_count} suspicious cluster(s)`,
      })
      queryClient.invalidateQueries({ queryKey: ['unknown-discovery-overview'] })
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to run unknown threat clustering'))
    } finally {
      setDiscovering(false)
    }
  }

  const submitFeedback = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!selectedClusterId) return
    setError(null)
    try {
      await api.post('/api/unknown-threats/feedback', {
        cluster_id: selectedClusterId,
        label: feedbackLabel,
        notes: feedbackNotes.trim() || null,
      })
      notify({ type: 'success', title: 'Analyst Feedback Recorded', message: feedbackLabel })
      setFeedbackNotes('')
      queryClient.invalidateQueries({ queryKey: ['unknown-discovery-overview'] })
      queryClient.invalidateQueries({ queryKey: ['unknown-cluster-detail', selectedClusterId] })
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to submit feedback'))
    }
  }

  const items = q.data?.items || []
  const clusters = overviewQ.data?.clusters || []

  const scatterPoints = useMemo(
    () =>
      clusters.flatMap((c) =>
        (c.visualization || []).map((pt) => ({
          ...pt,
          cluster_code: c.cluster_code,
        }))
      ),
    [clusters]
  )

  const distinctSources = new Set(items.map((i) => i.source_ip)).size

  return (
    <div className="space-y-5">
      <PageHeader
        title="Unknown Threat Discovery Engine"
        subtitle="Independent novelty scoring, DBSCAN/HDBSCAN suspicious-flow clustering, and analyst investigation workflow"
        actions={
          isAnalystOrAdmin && (
            <button onClick={runClustering} disabled={discovering} className="soc-btn-primary">
              <Compass className="w-3.5 h-3.5" />
              {discovering ? 'Clustering...' : 'Run Discovery Clustering'}
            </button>
          )
        }
      />

      <div className="bg-[#111318] border border-[#232732] rounded-lg px-4 py-2.5 text-[12px] text-[#9CA3AF]">
        Note: Novelty scores and clusters highlight traffic that deviates from learned baselines without confidently matching known attack signatures. Anomaly detection alone does <span className="text-[#FCD34D] font-medium">not</span> automatically confirm a zero-day attack; analyst feedback is stored separately without automatic retraining.
      </div>

      {error && <ErrorBanner message={error} onDismiss={() => setError(null)} />}

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3.5">
        <MetricCard label="Discovered Clusters" value={overviewQ.data?.total_clusters ?? 0} icon={Layers} tone="cyan" loading={overviewQ.isLoading} />
        <MetricCard label="New Suspicious Patterns" value={overviewQ.data?.new_patterns_count ?? 0} icon={AlertTriangle} tone="warning" loading={overviewQ.isLoading} />
        <MetricCard label="Anomalous Flows" value={q.data?.total ?? 0} icon={HelpCircle} tone="high" loading={q.isLoading} />
        <MetricCard label="Distinct Sources" value={distinctSources} icon={Activity} tone="accent" loading={q.isLoading} />
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <ChartContainer title="Novelty Score Distribution" subtitle="Normalized 0–100 novelty score buckets">
          {(overviewQ.data?.novelty_distribution || []).some((d) => d.value > 0) ? (
            <DistributionBarChart data={overviewQ.data?.novelty_distribution || []} color="#FBBF24" />
          ) : (
            <EmptyState title="No Novelty Scores" message="Suspicious flows will populate the novelty distribution." />
          )}
        </ChartContainer>

        <div className="lg:col-span-2">
          <ChartContainer title="Suspicious Cluster Projection (2D PCA)" subtitle="Grouped suspicious traffic patterns (routine benign flows excluded)">
            {scatterPoints.length > 0 ? (
              <div className="h-60 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <ScatterChart margin={{ top: 10, right: 16, bottom: 10, left: -12 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#232732" />
                    <XAxis type="number" dataKey="x" name="PC1" stroke="#6B7280" tick={{ fontSize: 11, fill: '#6B7280' }} />
                    <YAxis type="number" dataKey="y" name="PC2" stroke="#6B7280" tick={{ fontSize: 11, fill: '#6B7280' }} />
                    <Tooltip
                      cursor={{ strokeDasharray: '3 3' }}
                      contentStyle={{ backgroundColor: '#1C2028', borderColor: '#2F3543', borderRadius: '6px', fontSize: 12, color: '#ECEEF2' }}
                    />
                    <Scatter name="Suspicious Flows" data={scatterPoints} fill="#2DD4BF" />
                  </ScatterChart>
                </ResponsiveContainer>
              </div>
            ) : (
              <EmptyState title="No Clusters Projected" message="Click 'Run Discovery Clustering' to group suspicious flows." />
            )}
          </ChartContainer>
        </div>
      </div>

      {/* Discovered Clusters Table */}
      <div className="soc-card p-4 space-y-3">
        <div className="flex items-center justify-between">
          <h2 className="text-[14px] font-semibold text-[#ECEEF2]">Discovered Threat Clusters</h2>
          <span className="text-[11px] text-[#6B7280]">Click any cluster to inspect full evidence &amp; record analyst feedback</span>
        </div>
        {overviewQ.isLoading ? (
          <LoadingSkeleton rows={4} />
        ) : clusters.length > 0 ? (
          <DataTable
            compact
            rows={clusters}
            rowKey={(c) => c.id}
            onRowClick={(c) => setSelectedClusterId(c.id)}
            columns={[
              { key: 'code', header: 'Cluster ID', render: (c) => <span className="font-mono font-semibold text-[#2DD4BF]">{c.cluster_code}</span> },
              { key: 'flows', header: 'Flows', render: (c) => <span className="font-mono">{c.flow_count}</span> },
              { key: 'ips', header: 'Src / Dst IPs', render: (c) => <span className="font-mono text-[12px]">{c.unique_source_ips.length} → {c.unique_destination_ips.length}</span> },
              { key: 'proto', header: 'Protocols', render: (c) => <span className="text-[12px]">{Object.keys(c.common_protocols).join(', ') || '—'}</span> },
              { key: 'nov', header: 'Novelty', render: (c) => <span className="font-mono font-semibold text-[#FCD34D]">{c.novelty_score.toFixed(1)}</span> },
              { key: 'first', header: 'First Seen', render: (c) => <span className="text-[11px] text-[#9CA3AF]">{formatTimestamp(c.first_observed_at)}</span> },
              { key: 'last', header: 'Last Seen', render: (c) => <span className="text-[11px] text-[#9CA3AF]">{formatTimestamp(c.last_observed_at)}</span> },
              { key: 'st', header: 'Status', render: (c) => <StatusBadge status={c.investigation_status} /> },
            ]}
          />
        ) : (
          <EmptyState title="No Clusters Discovered Yet" message="Run discovery clustering once suspicious or anomalous flows are observed." />
        )}
      </div>

      {/* Suspicious Flow Table */}
      <div className="space-y-3">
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
            onRowClick={(r) => setSelectedFlow(r)}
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

      {/* Cluster Evidence & Analyst Feedback Drawer */}
      <DetailDrawer
        open={selectedClusterId !== null}
        onClose={() => setSelectedClusterId(null)}
        title={clusterDetailQ.data ? `Cluster ${clusterDetailQ.data.cluster_code}` : 'Cluster Evidence'}
        subtitle={clusterDetailQ.data ? `${clusterDetailQ.data.flow_count} flows • Novelty ${clusterDetailQ.data.novelty_score.toFixed(1)}/100` : ''}
      >
        {clusterDetailQ.isLoading && <LoadingSkeleton rows={4} />}
        {clusterDetailQ.data && (
          <div className="space-y-4 text-[12px]">
            <div className="p-3 rounded bg-[#15181E] border border-[#232732] space-y-1">
              <div className="font-semibold text-[#ECEEF2]">Anomaly Evidence</div>
              <p className="text-[#9CA3AF]">{clusterDetailQ.data.anomaly_evidence.pattern_summary}</p>
              <div className="flex gap-4 font-mono text-[11px] text-[#2DD4BF] pt-1">
                <span>Mean AE: {clusterDetailQ.data.anomaly_evidence.mean_ae_score}</span>
                <span>Mean IForest: {clusterDetailQ.data.anomaly_evidence.mean_iforest_score}</span>
                <span>Uncertainty: {clusterDetailQ.data.anomaly_evidence.mean_uncertainty}</span>
              </div>
            </div>

            <div className="grid grid-cols-2 gap-3">
              <div className="p-3 rounded bg-[#15181E] border border-[#232732]">
                <div className="text-[#6B7280] mb-1">Unique Source IPs</div>
                <div className="font-mono text-[11px] text-[#ECEEF2] space-y-0.5">
                  {clusterDetailQ.data.unique_source_ips.map((ip) => (
                    <div key={ip}>{ip}</div>
                  ))}
                </div>
              </div>
              <div className="p-3 rounded bg-[#15181E] border border-[#232732]">
                <div className="text-[#6B7280] mb-1">Unique Destination IPs</div>
                <div className="font-mono text-[11px] text-[#ECEEF2] space-y-0.5">
                  {clusterDetailQ.data.unique_destination_ips.map((ip) => (
                    <div key={ip}>{ip}</div>
                  ))}
                </div>
              </div>
            </div>

            {clusterDetailQ.data.related_incidents.length > 0 && (
              <div className="p-3 rounded bg-[#15181E] border border-[#232732] space-y-1">
                <div className="font-semibold text-[#ECEEF2]">Related Incidents</div>
                {clusterDetailQ.data.related_incidents.map((inc) => (
                  <div key={inc.id} className="flex justify-between text-[11px]">
                    <span className="font-mono text-[#7C86E8]">{inc.incident_code} — {inc.title}</span>
                    <StatusBadge status={inc.status} />
                  </div>
                ))}
              </div>
            )}

            {isAnalystOrAdmin && (
              <form onSubmit={submitFeedback} className="p-3 rounded bg-[#15181E] border border-[#232732] space-y-2.5">
                <div className="font-semibold text-[#ECEEF2] flex items-center gap-1.5">
                  <ShieldAlert className="w-3.5 h-3.5 text-[#FCD34D]" /> Analyst Investigation Feedback
                </div>
                <select
                  value={feedbackLabel}
                  onChange={(e) => setFeedbackLabel(e.target.value)}
                  className="soc-input w-full"
                >
                  {FEEDBACK_LABELS.map((opt) => (
                    <option key={opt.value} value={opt.value}>
                      {opt.label}
                    </option>
                  ))}
                </select>
                <textarea
                  value={feedbackNotes}
                  onChange={(e) => setFeedbackNotes(e.target.value)}
                  placeholder="Investigation notes (stored separately from model predictions)..."
                  rows={2}
                  className="soc-input w-full"
                />
                <button type="submit" className="soc-btn-primary">
                  Save Analyst Assessment
                </button>
              </form>
            )}

            {clusterDetailQ.data.feedback.length > 0 && (
              <div className="space-y-1.5">
                <div className="font-semibold text-[#ECEEF2]">Feedback History</div>
                {clusterDetailQ.data.feedback.map((fb) => (
                  <div key={fb.id} className="p-2.5 rounded bg-[#111318] border border-[#232732]">
                    <div className="flex justify-between text-[11px]">
                      <span className="font-mono text-[#2DD4BF]">{fb.label}</span>
                      <span className="text-[#6B7280]">{fb.analyst_username} • {formatTimestamp(fb.created_at)}</span>
                    </div>
                    {fb.notes && <p className="text-[#9CA3AF] mt-1">{fb.notes}</p>}
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </DetailDrawer>

      {/* Individual Flow Drawer */}
      <DetailDrawer
        open={selectedFlow !== null}
        onClose={() => setSelectedFlow(null)}
        title={selectedFlow ? `Unknown Threat Evidence — ${selectedFlow.source_ip}` : ''}
        subtitle={selectedFlow ? `${selectedFlow.detection_category || selectedFlow.prediction} • ${selectedFlow.protocol}:${selectedFlow.destination_port}` : ''}
      >
        {selectedFlow && (
          <div className="space-y-4 text-[12px]">
            <div className="grid grid-cols-3 gap-2.5">
              <div className="bg-[#15181E] border border-[#232732] p-3 rounded-md">
                <div className="text-[#6B7280]">Autoencoder</div>
                <div className="font-mono text-[15px] font-semibold text-[#FCD34D] mt-0.5">{selectedFlow.anomaly_score.toFixed(4)}</div>
              </div>
              <div className="bg-[#15181E] border border-[#232732] p-3 rounded-md">
                <div className="text-[#6B7280]">Isolation Forest</div>
                <div className="font-mono text-[15px] font-semibold text-[#2DD4BF] mt-0.5">{(selectedFlow.isolation_forest_score ?? 0).toFixed(4)}</div>
              </div>
              <div className="bg-[#15181E] border border-[#232732] p-3 rounded-md">
                <div className="text-[#6B7280]">Uncertainty</div>
                <div className="font-mono text-[15px] font-semibold text-[#ECEEF2] mt-0.5">{((selectedFlow.uncertainty ?? 0) * 100).toFixed(1)}%</div>
              </div>
            </div>
            <ShapExplanationPanel explanation={selectedFlow.explanation} />
          </div>
        )}
      </DetailDrawer>
    </div>
  )
}
