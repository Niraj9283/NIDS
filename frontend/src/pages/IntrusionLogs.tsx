import React, { useEffect, useState } from 'react'
import { useNavigate, useSearchParams } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { api, extractErrorMessage } from '../services/api'
import { formatTimestamp } from '../utils/formatters'
import { PageHeader } from '../components/common/PageHeader'
import { FilterDropdown, SearchBar } from '../components/common/Controls'
import { DataTable } from '../components/tables/DataTable'
import { DetailDrawer } from '../components/common/DetailDrawer'
import { EmptyState, ErrorBanner } from '../components/common/EmptyState'
import { LoadingSkeleton } from '../components/common/LoadingSkeleton'
import { PredictionBadge, SeverityBadge } from '../components/common/SeverityBadge'
import { ShapExplanationPanel } from '../components/security/ShapExplanationPanel'
import type { DetectionRecord } from '../types'

export const IntrusionLogs: React.FC = () => {
  const navigate = useNavigate()
  const [searchParams] = useSearchParams()
  const [page, setPage] = useState(1)
  const [search, setSearch] = useState(searchParams.get('search') || '')
  const [severity, setSeverity] = useState('')
  const [prediction, setPrediction] = useState('')
  const [days, setDays] = useState('')
  const [sortBy, setSortBy] = useState('detected_at')
  const [selected, setSelected] = useState<DetectionRecord | null>(null)

  useEffect(() => {
    const q = searchParams.get('search')
    if (q !== null) setSearch(q)
  }, [searchParams])

  const logsQ = useQuery({
    queryKey: ['intrusion-logs', page, search, severity, prediction, days, sortBy],
    queryFn: async () => {
      const params = new URLSearchParams({
        page: String(page),
        page_size: '20',
        sort_by: sortBy,
        sort_dir: 'desc',
      })
      if (search) params.set('search', search)
      if (severity) params.set('severity', severity)
      if (prediction) params.set('prediction', prediction)
      if (days) params.set('days', days)
      return (
        await api.get<{ page: number; page_size: number; total: number; items: DetectionRecord[] }>(
          `/api/detection/history?${params}`
        )
      ).data
    },
  })

  const totalPages = logsQ.data ? Math.max(1, Math.ceil(logsQ.data.total / logsQ.data.page_size)) : 1

  return (
    <div className="space-y-5">
      <PageHeader
        title="Intrusion Logs"
        subtitle="Searchable, paginated detection audit trail with SHAP feature attribution and MITRE context"
      />

      <div className="soc-card p-3 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-2.5">
        <SearchBar
          value={search}
          onChange={(v) => {
            setSearch(v)
            setPage(1)
          }}
          placeholder="Search IP or category..."
        />
        <FilterDropdown
          value={severity}
          onChange={(v) => {
            setSeverity(v)
            setPage(1)
          }}
          options={[
            { label: 'All Severities', value: '' },
            { label: 'CRITICAL', value: 'CRITICAL' },
            { label: 'HIGH', value: 'HIGH' },
            { label: 'MEDIUM', value: 'MEDIUM' },
            { label: 'LOW', value: 'LOW' },
            { label: 'INFORMATIONAL', value: 'INFORMATIONAL' },
          ]}
        />
        <FilterDropdown
          value={prediction}
          onChange={(v) => {
            setPrediction(v)
            setPage(1)
          }}
          options={[
            { label: 'All Outcomes', value: '' },
            { label: 'Malicious', value: 'Malicious' },
            { label: 'Suspicious', value: 'Suspicious' },
            { label: 'Benign', value: 'Benign' },
          ]}
        />
        <FilterDropdown
          value={days}
          onChange={(v) => {
            setDays(v)
            setPage(1)
          }}
          options={[
            { label: 'All Time', value: '' },
            { label: 'Last 24 Hours', value: '1' },
            { label: 'Last 7 Days', value: '7' },
            { label: 'Last 30 Days', value: '30' },
          ]}
        />
        <FilterDropdown
          value={sortBy}
          onChange={setSortBy}
          options={[
            { label: 'Sort: Most Recent', value: 'detected_at' },
            { label: 'Sort: Risk Score', value: 'risk_score' },
            { label: 'Sort: Confidence', value: 'confidence' },
          ]}
        />
      </div>

      {logsQ.isError && (
        <ErrorBanner
          message={extractErrorMessage(logsQ.error, 'Failed to load intrusion logs')}
          onRetry={() => logsQ.refetch()}
        />
      )}

      {logsQ.isLoading ? (
        <LoadingSkeleton rows={6} />
      ) : logsQ.data && logsQ.data.items.length > 0 ? (
        <>
          <DataTable
            rows={logsQ.data.items}
            rowKey={(r) => r.id ?? `${r.source_ip}-${r.detected_at}`}
            onRowClick={(r) => setSelected(r)}
            columns={[
              { key: 'time', header: 'Detected', render: (r) => <span className="text-[12px] text-[#9CA3AF]">{formatTimestamp(r.detected_at)}</span> },
              { key: 'src', header: 'Source IP', render: (r) => <span className="font-mono text-[12px]">{r.source_ip}</span> },
              { key: 'dst', header: 'Target', render: (r) => <span className="font-mono text-[12px]">{r.destination_ip}:{r.destination_port}</span> },
              { key: 'pred', header: 'Status', render: (r) => <PredictionBadge prediction={r.prediction} /> },
              { key: 'cat', header: 'Category', render: (r) => <span className="text-[12px]">{r.attack_category}</span> },
              { key: 'conf', header: 'Confidence', render: (r) => <span className="font-mono text-[12px] text-[#9CA3AF]">{(r.confidence * 100).toFixed(0)}%</span> },
              { key: 'risk', header: 'Risk', render: (r) => <span className="font-mono font-semibold text-[12px]">{r.risk_score}</span> },
              { key: 'sev', header: 'Severity', render: (r) => <SeverityBadge severity={r.severity} /> },
            ]}
          />
          <div className="flex items-center justify-between text-[12px] text-[#9CA3AF]">
            <span>
              Page {page} of {totalPages} ({logsQ.data.total.toLocaleString()} records)
            </span>
            <div className="flex gap-2">
              <button
                onClick={() => setPage((p) => Math.max(1, p - 1))}
                disabled={page <= 1}
                className="soc-btn-secondary py-1 px-3"
              >
                Previous
              </button>
              <button
                onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                disabled={page >= totalPages}
                className="soc-btn-secondary py-1 px-3"
              >
                Next
              </button>
            </div>
          </div>
        </>
      ) : (
        <EmptyState title="No Intrusion Logs Found" message="No detection logs match the selected filters." />
      )}

      <DetailDrawer
        open={selected !== null}
        onClose={() => setSelected(null)}
        title={selected ? `Event #${selected.id} — ${selected.attack_category}` : ''}
        subtitle={selected ? `${selected.source_ip} → ${selected.destination_ip}:${selected.destination_port}` : ''}
      >
        {selected && (
          <div className="space-y-4">
            <div className="grid grid-cols-2 gap-2.5 p-3 rounded-md bg-[#111318] border border-[#232732] text-[12px]">
              <div><span className="text-[#6B7280]">Protocol:</span> <span className="font-mono text-[#ECEEF2]">{selected.protocol}</span></div>
              <div><span className="text-[#6B7280]">Confidence:</span> <span className="font-mono text-[#2DD4BF]">{(selected.confidence * 100).toFixed(1)}%</span></div>
              <div><span className="text-[#6B7280]">Risk Score:</span> <span className="font-mono text-[#ECEEF2]">{selected.risk_score}</span></div>
              <div><span className="text-[#6B7280]">Status:</span> <PredictionBadge prediction={selected.prediction} /></div>
            </div>
            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                onClick={() => navigate('/incidents')}
                className="soc-btn-secondary py-1 px-2.5 text-[11px]"
              >
                Open Incident Workspace
              </button>
              <button
                type="button"
                onClick={() => navigate('/prevention')}
                className="soc-btn-secondary py-1 px-2.5 text-[11px]"
              >
                Prevention Controls
              </button>
            </div>
            <ShapExplanationPanel explanation={selected.explanation} />
          </div>
        )}
      </DetailDrawer>
    </div>
  )
}
