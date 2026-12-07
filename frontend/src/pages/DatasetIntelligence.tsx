import React, { useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { Database, FileSpreadsheet, Upload } from 'lucide-react'
import { api, extractErrorMessage } from '../services/api'
import { useAuth } from '../context/AuthContext'
import { useToast } from '../components/common/ToastContext'
import { formatBytes } from '../utils/formatters'
import { PageHeader } from '../components/common/PageHeader'
import { DetailDrawer } from '../components/common/DetailDrawer'
import { EmptyState, ErrorBanner } from '../components/common/EmptyState'
import { StatusBadge } from '../components/common/SeverityBadge'
import { ChartContainer } from '../components/charts/ChartContainer'
import { DistributionBarChart } from '../components/charts/TrafficCharts'

interface BuiltinDatasetProfile {
  dataset_name: string
  available: boolean
  total_raw_rows: number
  total_clean_rows: number
  missing_values_total: number
  infinite_values_total: number
  duplicate_rows_total: number
  feature_columns: string[]
  class_distribution: Record<string, number>
  notes: string[]
}

export const DatasetIntelligence: React.FC = () => {
  const { isAnalystOrAdmin } = useAuth()
  const { notify } = useToast()
  const queryClient = useQueryClient()
  const [dragging, setDragging] = useState(false)
  const [uploading, setUploading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [selectedProfile, setSelectedProfile] = useState<BuiltinDatasetProfile | null>(null)

  const q = useQuery({
    queryKey: ['datasets-intelligence'],
    queryFn: async () =>
      (
        await api.get<{
          builtin_profiles: Record<string, BuiltinDatasetProfile>
          uploaded_datasets: Array<{
            id: number
            name: string
            file_size_bytes: number
            row_count: number
            column_count: number
            created_at: string
          }>
        }>('/api/datasets')
      ).data,
  })

  const uploadFile = async (file: File) => {
    if (!file.name.toLowerCase().endsWith('.csv')) {
      setError('Only .csv files are supported for dataset profiling.')
      return
    }
    setError(null)
    setUploading(true)
    try {
      const form = new FormData()
      form.append('file', file)
      const res = await api.post<{ name: string; row_count: number; column_count: number }>(
        '/api/datasets/upload',
        form,
        { headers: { 'Content-Type': 'multipart/form-data' } }
      )
      notify({
        type: 'success',
        title: 'Dataset Profiled',
        message: `${res.data.name}: ${res.data.row_count.toLocaleString()} rows × ${res.data.column_count} cols`,
      })
      queryClient.invalidateQueries({ queryKey: ['datasets-intelligence'] })
    } catch (err) {
      setError(extractErrorMessage(err, 'Dataset upload failed'))
    } finally {
      setUploading(false)
    }
  }

  const cicProfile = q.data?.builtin_profiles?.['CIC-IDS2017']
  const cicClassData = cicProfile?.available
    ? Object.entries(cicProfile.class_distribution)
        .slice(0, 10)
        .map(([name, value]) => ({ name, value }))
    : []

  return (
    <div className="space-y-5">
      <PageHeader
        title="Dataset Intelligence"
        subtitle="Schema adapters, leakage audit, missing/infinite value profiling, and CSV dataset management"
      />

      {error && <ErrorBanner message={error} onDismiss={() => setError(null)} />}

      {/* Drag & Drop Upload Zone */}
      {isAnalystOrAdmin && (
        <label
          onDragOver={(e) => {
            e.preventDefault()
            setDragging(true)
          }}
          onDragLeave={() => setDragging(false)}
          onDrop={(e) => {
            e.preventDefault()
            setDragging(false)
            const file = e.dataTransfer.files?.[0]
            if (file) uploadFile(file)
          }}
          className={`block border-2 border-dashed rounded-lg p-6 text-center cursor-pointer transition-colors ${
            dragging
              ? 'border-[#5E6AD2] bg-[#5E6AD2]/10'
              : 'border-[#2F3543] bg-[#15181E] hover:border-[#5E6AD2]/60'
          }`}
        >
          <Upload className="w-6 h-6 text-[#A5B4FC] mx-auto mb-2" />
          <div className="text-[13px] font-medium text-[#ECEEF2]">
            {uploading ? 'Profiling CSV dataset...' : 'Drag and drop a CSV dataset here, or click to browse'}
          </div>
          <div className="text-[11px] text-[#6B7280] mt-1">
            Validates schema, counts NaN/Infinity values, checks duplicate leakage risk (max 50 MB UI upload)
          </div>
          <input
            type="file"
            accept=".csv"
            className="hidden"
            onChange={(e) => {
              const f = e.target.files?.[0]
              if (f) uploadFile(f)
            }}
          />
        </label>
      )}

      {/* Dataset Inventory */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {Object.values(q.data?.builtin_profiles || {}).map((ds) => (
          <div
            key={ds.dataset_name}
            onClick={() => ds.available && setSelectedProfile(ds)}
            className={`soc-card p-4 space-y-3 text-[12px] ${ds.available ? 'cursor-pointer hover:border-[#5E6AD2]/50' : ''}`}
          >
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Database className="w-4 h-4 text-[#A5B4FC]" />
                <span className="text-[14px] font-semibold text-[#ECEEF2]">{ds.dataset_name}</span>
              </div>
              <StatusBadge status={ds.available ? 'AVAILABLE' : 'NOT_TRAINED'} />
            </div>

            {ds.available ? (
              <div className="grid grid-cols-4 gap-2 pt-1">
                <div className="bg-[#111318] p-2 rounded border border-[#232732]">
                  <div className="text-[#6B7280] text-[10px]">Raw Rows</div>
                  <div className="font-mono font-semibold text-[#ECEEF2]">{ds.total_raw_rows.toLocaleString()}</div>
                </div>
                <div className="bg-[#111318] p-2 rounded border border-[#232732]">
                  <div className="text-[#6B7280] text-[10px]">Clean Unique</div>
                  <div className="font-mono font-semibold text-[#34D399]">{ds.total_clean_rows.toLocaleString()}</div>
                </div>
                <div className="bg-[#111318] p-2 rounded border border-[#232732]">
                  <div className="text-[#6B7280] text-[10px]">Duplicates</div>
                  <div className="font-mono font-semibold text-[#FCD34D]">{ds.duplicate_rows_total.toLocaleString()}</div>
                </div>
                <div className="bg-[#111318] p-2 rounded border border-[#232732]">
                  <div className="text-[#6B7280] text-[10px]">NaN / Inf</div>
                  <div className="font-mono font-semibold text-[#ECEEF2]">{ds.missing_values_total} / {ds.infinite_values_total}</div>
                </div>
              </div>
            ) : (
              <p className="text-[#6B7280]">{ds.notes?.[0] || 'Raw files not downloaded to datasets/raw/.'}</p>
            )}
          </div>
        ))}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <ChartContainer title="CIC-IDS2017 Class Distribution (Top 10)" subtitle="Raw record counts across traffic categories">
          {cicClassData.length > 0 ? (
            <DistributionBarChart data={cicClassData} color="#5E6AD2" />
          ) : (
            <EmptyState title="No Built-in Dataset Profile" message="Run dataset profiling to visualize class balance." />
          )}
        </ChartContainer>

        <div className="soc-card p-4 space-y-3">
          <h2 className="text-[14px] font-semibold text-[#ECEEF2]">Uploaded Custom Datasets</h2>
          {q.data && q.data.uploaded_datasets.length > 0 ? (
            <div className="space-y-2 text-[12px]">
              {q.data.uploaded_datasets.map((u) => (
                <div key={u.id} className="flex items-center justify-between px-3 py-2.5 rounded-md bg-[#111318] border border-[#232732]">
                  <div className="flex items-center gap-2 min-w-0">
                    <FileSpreadsheet className="w-4 h-4 text-[#2DD4BF] shrink-0" />
                    <span className="font-mono text-[#ECEEF2] truncate">{u.name}</span>
                  </div>
                  <span className="text-[#9CA3AF] font-mono shrink-0">
                    {u.row_count.toLocaleString()} rows × {u.column_count} cols ({formatBytes(u.file_size_bytes)})
                  </span>
                </div>
              ))}
            </div>
          ) : (
            <EmptyState title="No Uploaded CSVs" message="Upload a CSV file above to inspect its quality and schema." />
          )}
        </div>
      </div>

      <DetailDrawer
        open={selectedProfile !== null}
        onClose={() => setSelectedProfile(null)}
        title={selectedProfile ? `${selectedProfile.dataset_name} Feature Explorer` : ''}
        subtitle={selectedProfile ? `${selectedProfile.feature_columns.length} extracted numeric features` : ''}
      >
        {selectedProfile && (
          <div className="space-y-4 text-[12px]">
            <div className="text-[11px] uppercase tracking-wider text-[#6B7280] font-semibold">
              Canonical / Extracted Columns
            </div>
            <div className="grid grid-cols-2 gap-1.5">
              {selectedProfile.feature_columns.map((col) => (
                <div key={col} className="px-2.5 py-1.5 rounded bg-[#15181E] border border-[#232732] font-mono text-[11px] text-[#ECEEF2] truncate">
                  {col}
                </div>
              ))}
            </div>
          </div>
        )}
      </DetailDrawer>
    </div>
  )
}
