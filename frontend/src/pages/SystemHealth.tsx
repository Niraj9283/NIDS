import React from 'react'
import { useQuery } from '@tanstack/react-query'
import { Cpu, Database, Gauge, HardDrive, Server } from 'lucide-react'
import {
  CartesianGrid,
  Legend,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import { api, extractErrorMessage } from '../services/api'
import { formatTimestamp } from '../utils/formatters'
import { PageHeader } from '../components/common/PageHeader'
import { MetricCard } from '../components/common/MetricCard'
import { StatusBadge } from '../components/common/SeverityBadge'
import { ErrorBanner } from '../components/common/EmptyState'
import { ChartContainer } from '../components/charts/ChartContainer'

interface SystemHealthPayload {
  overall_status: string
  backend_status: string
  database_status: string
  packet_capture_status: string
  flow_worker_status: string
  ai_inference_status: string
  websocket_connections: { total: number; monitoring: number; alerts: number; dashboard: number }
  queue_utilization_pct: number
  processing_throughput_pps: number
  api_response_time_ms: { avg_ms: number; p95_ms: number; samples: number }
  inference_latency_ms: number
  capture_worker: {
    health: string
    worker_status: string
    queue_depth: number
    max_queue_size: number
    queue_utilization_pct: number
    packet_loss_pct: number
    last_error?: string | null
  }
  models_loaded: Record<string, boolean>
}

interface SystemMetricsPayload {
  cpu_percent: number
  cpu_cores: number
  memory_total_mb: number
  memory_used_mb: number
  memory_percent: number
  disk_total_gb: number
  disk_used_gb: number
  disk_percent: number
  api_response_time_ms: { avg_ms: number; p95_ms: number }
  processing_throughput_pps: number
  gpu: { cuda_available: boolean; device_name?: string | null }
}

export const SystemHealth: React.FC = () => {
  const healthQ = useQuery({
    queryKey: ['system-health'],
    queryFn: async () => (await api.get<SystemHealthPayload>('/api/system/health')).data,
    refetchInterval: 5000,
  })
  const metricsQ = useQuery({
    queryKey: ['system-metrics'],
    queryFn: async () => (await api.get<SystemMetricsPayload>('/api/system/metrics')).data,
    refetchInterval: 5000,
  })
  const historyQ = useQuery({
    queryKey: ['system-performance-history'],
    queryFn: async () =>
      (
        await api.get<{
          items: Array<{
            timestamp: string
            cpu_percent: number
            memory_percent: number
            disk_percent: number
            queue_utilization_pct: number
            api_avg_ms: number
          }>
        }>('/api/system/performance-history')
      ).data,
    refetchInterval: 10000,
  })
  const logsQ = useQuery({
    queryKey: ['system-logs'],
    queryFn: async () =>
      (
        await api.get<{
          system_logs: Array<{ id: number; level: string; category: string; message: string; created_at: string }>
        }>('/api/system/logs')
      ).data,
  })

  const h = healthQ.data
  const m = metricsQ.data
  const hist = historyQ.data?.items || []

  return (
    <div className="space-y-5">
      <PageHeader
        title="System Health & Diagnostics"
        subtitle="Real-time telemetry across backend, database, packet capture, workers, WebSockets, disk, latency, and AI models"
        meta={
          h && (
            <StatusBadge
              status={
                h.overall_status === 'HEALTHY'
                  ? 'AVAILABLE'
                  : h.overall_status === 'DEGRADED'
                    ? 'SUSPICIOUS'
                    : 'CRITICAL'
              }
            />
          )
        }
      />

      {healthQ.isError && (
        <ErrorBanner
          message={extractErrorMessage(healthQ.error, 'Failed to load system health')}
          onRetry={() => {
            healthQ.refetch()
            metricsQ.refetch()
          }}
        />
      )}

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3.5">
        <MetricCard
          label="Overall / Database"
          value={`${h?.overall_status || '—'} / ${h?.database_status || '—'}`}
          description={`Capture: ${h?.packet_capture_status || 'STOPPED'} • Worker: ${h?.flow_worker_status || 'IDLE'}`}
          icon={Database}
          tone={h?.overall_status === 'HEALTHY' ? 'success' : h?.overall_status === 'DEGRADED' ? 'warning' : 'critical'}
          loading={healthQ.isLoading}
        />
        <MetricCard
          label={`CPU Utilization (${m?.cpu_cores ?? '—'} cores)`}
          value={m ? `${m.cpu_percent.toFixed(1)}%` : '—'}
          description={m ? `Disk: ${m.disk_percent.toFixed(1)}% (${m.disk_used_gb}/${m.disk_total_gb} GB)` : undefined}
          icon={Cpu}
          tone="accent"
          loading={metricsQ.isLoading}
        />
        <MetricCard
          label="Memory & Queue"
          value={m ? `${m.memory_percent.toFixed(1)}% RAM` : '—'}
          description={`Queue: ${h?.queue_utilization_pct?.toFixed(1) ?? '0.0'}% • Throughput: ${h?.processing_throughput_pps?.toFixed(1) ?? '0.0'} pps`}
          icon={HardDrive}
          tone="cyan"
          loading={metricsQ.isLoading}
        />
        <MetricCard
          label="API & Inference Latency"
          value={h ? `${h.api_response_time_ms.avg_ms.toFixed(1)} ms` : '—'}
          description={`P95 API: ${h?.api_response_time_ms.p95_ms.toFixed(1) ?? '0.0'} ms • ML: ${h?.inference_latency_ms ?? 0} ms • WS: ${h?.websocket_connections?.total ?? 0}`}
          icon={Gauge}
          tone="success"
        />
      </div>

      {hist.length > 0 && (
        <ChartContainer title="Historical System Performance" subtitle="Rolling CPU, RAM, Disk, and Queue utilization snapshots">
          <div className="h-56 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={hist.slice(-30)} margin={{ top: 8, right: 12, left: -12, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#232732" vertical={false} />
                <XAxis dataKey="timestamp" tickFormatter={(v) => String(v).slice(11, 19)} stroke="#6B7280" tick={{ fontSize: 10, fill: '#9CA3AF' }} />
                <YAxis domain={[0, 100]} stroke="#6B7280" tick={{ fontSize: 11, fill: '#6B7280' }} />
                <Tooltip contentStyle={{ backgroundColor: '#1C2028', borderColor: '#2F3543', borderRadius: '6px', fontSize: 12, color: '#ECEEF2' }} />
                <Legend wrapperStyle={{ fontSize: 11 }} />
                <Line type="monotone" dataKey="cpu_percent" stroke="#5E6AD2" strokeWidth={2} dot={false} name="CPU %" />
                <Line type="monotone" dataKey="memory_percent" stroke="#2DD4BF" strokeWidth={2} dot={false} name="RAM %" />
                <Line type="monotone" dataKey="disk_percent" stroke="#FBBF24" strokeWidth={1.5} dot={false} name="Disk %" />
                <Line type="monotone" dataKey="queue_utilization_pct" stroke="#F43F5E" strokeWidth={1.5} dot={false} name="Queue %" />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </ChartContainer>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="soc-card p-4 space-y-3 text-[12px]">
          <div className="flex items-center justify-between">
            <h2 className="text-[14px] font-semibold text-[#ECEEF2]">AI Model Artifacts Loaded</h2>
            <span className="text-[11px] text-[#6B7280]">
              Compute: {m?.gpu.cuda_available ? m.gpu.device_name : 'CPU Mode'}
            </span>
          </div>
          <div className="grid grid-cols-2 gap-2">
            {Object.entries(h?.models_loaded || {}).map(([name, loaded]) => (
              <div key={name} className="flex items-center justify-between px-3 py-2 rounded-md bg-[#111318] border border-[#232732]">
                <span className="font-mono text-[#ECEEF2]">{name}</span>
                <StatusBadge status={loaded ? 'AVAILABLE' : 'NOT_TRAINED'} />
              </div>
            ))}
          </div>
        </div>

        <div className="soc-card p-4 space-y-3 text-[12px]">
          <div className="flex items-center justify-between">
            <h2 className="text-[14px] font-semibold text-[#ECEEF2]">Packet Capture Worker &amp; Queue</h2>
            <StatusBadge status={h?.capture_worker?.health || 'IDLE'} />
          </div>
          <div className="grid grid-cols-2 gap-2.5 text-[#9CA3AF]">
            <div className="bg-[#111318] p-2.5 rounded-md border border-[#232732]">
              <div className="text-[11px] text-[#6B7280]">Queue Depth</div>
              <div className="font-mono text-[#ECEEF2] font-semibold">
                {h?.capture_worker?.queue_depth ?? 0} / {h?.capture_worker?.max_queue_size ?? 10000}
              </div>
            </div>
            <div className="bg-[#111318] p-2.5 rounded-md border border-[#232732]">
              <div className="text-[11px] text-[#6B7280]">Packet Loss</div>
              <div className="font-mono text-[#ECEEF2] font-semibold">
                {h?.capture_worker?.packet_loss_pct ?? 0}%
              </div>
            </div>
          </div>
          {h?.capture_worker?.last_error && (
            <div className="text-[#FDA4AF] bg-[#F43F5E]/10 border border-[#F43F5E]/30 p-2.5 rounded-md">
              {h.capture_worker.last_error}
            </div>
          )}
        </div>
      </div>

      <div className="soc-card p-4 space-y-3">
        <div className="flex items-center gap-2">
          <Server className="w-4 h-4 text-[#A5B4FC]" />
          <h2 className="text-[14px] font-semibold text-[#ECEEF2]">Recent System &amp; Error Logs</h2>
        </div>
        <div className="space-y-1.5 max-h-64 overflow-y-auto text-[12px]">
          {(logsQ.data?.system_logs || []).map((l) => (
            <div key={l.id} className="flex flex-wrap justify-between px-3 py-2 rounded-md bg-[#111318] border border-[#232732]">
              <span>
                <span className="text-[#2DD4BF] font-mono mr-2">[{l.category}]</span>
                <span className="text-[#ECEEF2]">{l.message}</span>
              </span>
              <span className="text-[#6B7280] text-[11px]">{formatTimestamp(l.created_at)}</span>
            </div>
          ))}
        </div>
      </div>
    </div>
  )
}
