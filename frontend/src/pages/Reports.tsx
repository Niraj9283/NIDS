import React, { useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { Download, FilePlus, FileText } from 'lucide-react'
import { api, extractErrorMessage, TOKEN_STORAGE_KEY } from '../services/api'
import { useAuth } from '../context/AuthContext'
import { useToast } from '../components/common/ToastContext'
import { formatBytes, formatTimestamp } from '../utils/formatters'
import { PageHeader } from '../components/common/PageHeader'
import { EmptyState, ErrorBanner } from '../components/common/EmptyState'
import { DataTable } from '../components/tables/DataTable'
import type { ReportItem } from '../types'

export const Reports: React.FC = () => {
  const { isAnalystOrAdmin } = useAuth()
  const { notify } = useToast()
  const queryClient = useQueryClient()
  const [reportType, setReportType] = useState('executive_summary')
  const [format, setFormat] = useState<'pdf' | 'csv'>('pdf')
  const [severity, setSeverity] = useState('')
  const [days, setDays] = useState(30)
  const [error, setError] = useState<string | null>(null)
  const [generating, setGenerating] = useState(false)

  const reportsQ = useQuery({
    queryKey: ['reports-list'],
    queryFn: async () => (await api.get<{ items: ReportItem[] }>('/api/reports')).data,
  })

  const generateReport = async () => {
    setError(null)
    setGenerating(true)
    try {
      const res = await api.post<{ filename: string }>('/api/reports/generate', {
        report_type: format === 'csv' ? 'intrusion_csv' : reportType,
        format,
        severity: severity || null,
        days,
      })
      notify({ type: 'success', title: 'Report Generated', message: res.data.filename })
      queryClient.invalidateQueries({ queryKey: ['reports-list'] })
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to generate report'))
    } finally {
      setGenerating(false)
    }
  }

  const downloadFile = async (filename: string) => {
    const token = localStorage.getItem(TOKEN_STORAGE_KEY)
    const res = await fetch(`/api/reports/download/${encodeURIComponent(filename)}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    })
    if (!res.ok) return
    const blob = await res.blob()
    const url = window.URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = filename
    a.click()
    window.URL.revokeObjectURL(url)
  }

  return (
    <div className="space-y-5">
      <PageHeader
        title="Security Reports & Exports"
        subtitle="Generate real database-backed PDF executive/incident reports and filtered CSV intrusion logs"
      />

      {error && <ErrorBanner message={error} onDismiss={() => setError(null)} />}

      <div className="soc-card p-4 grid grid-cols-1 md:grid-cols-5 gap-3 items-end text-[12px]">
        <div>
          <label className="block text-[#9CA3AF] mb-1">Report Type</label>
          <select value={reportType} onChange={(e) => setReportType(e.target.value)} className="soc-input w-full">
            <option value="executive_summary">Executive &amp; Traffic Summary</option>
            <option value="model_performance">Model Evaluation Report</option>
            <option value="incident_report">Incident Summary Report</option>
          </select>
        </div>
        <div>
          <label className="block text-[#9CA3AF] mb-1">Export Format</label>
          <select value={format} onChange={(e) => setFormat(e.target.value as 'pdf' | 'csv')} className="soc-input w-full">
            <option value="pdf">PDF Document</option>
            <option value="csv">CSV Intrusion Export</option>
          </select>
        </div>
        <div>
          <label className="block text-[#9CA3AF] mb-1">Severity Filter (CSV)</label>
          <select value={severity} onChange={(e) => setSeverity(e.target.value)} className="soc-input w-full">
            <option value="">All Severities</option>
            <option value="CRITICAL">CRITICAL</option>
            <option value="HIGH">HIGH</option>
            <option value="MEDIUM">MEDIUM</option>
          </select>
        </div>
        <div>
          <label className="block text-[#9CA3AF] mb-1">Period (Days)</label>
          <input
            type="number"
            min={1}
            max={365}
            value={days}
            onChange={(e) => setDays(Number(e.target.value) || 30)}
            className="soc-input w-full font-mono"
          />
        </div>
        <button
          onClick={generateReport}
          disabled={generating || !isAnalystOrAdmin}
          className="soc-btn-primary w-full"
        >
          <FilePlus className="w-3.5 h-3.5" />
          {generating ? 'Generating...' : 'Generate Report'}
        </button>
      </div>

      {reportsQ.data && reportsQ.data.items.length > 0 ? (
        <DataTable
          rows={reportsQ.data.items}
          rowKey={(r) => r.filename}
          columns={[
            {
              key: 'name',
              header: 'Report Filename',
              render: (r) => (
                <div className="flex items-center gap-2 font-mono text-[12px]">
                  <FileText className="w-3.5 h-3.5 text-[#A5B4FC]" />
                  <span>{r.filename}</span>
                </div>
              ),
            },
            { key: 'fmt', header: 'Format', render: (r) => <span className="uppercase text-[11px] font-semibold text-[#2DD4BF]">{r.format}</span> },
            { key: 'size', header: 'Size', render: (r) => <span className="font-mono text-[12px]">{formatBytes(r.size_bytes)}</span> },
            { key: 'date', header: 'Generated', render: (r) => <span className="text-[12px] text-[#9CA3AF]">{formatTimestamp(r.created_at)}</span> },
            {
              key: 'dl',
              header: 'Action',
              render: (r) => (
                <button onClick={() => downloadFile(r.filename)} className="soc-btn-secondary py-1 px-2.5 text-[11px]">
                  <Download className="w-3.5 h-3.5" /> Download
                </button>
              ),
            },
          ]}
        />
      ) : (
        <EmptyState title="No Reports Generated" message="Generate a PDF or CSV report above to download it." />
      )}
    </div>
  )
}
