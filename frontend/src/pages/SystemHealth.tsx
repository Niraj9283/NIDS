import React from 'react'
import { useQuery } from '@tanstack/react-query'
import { Activity, Cpu, Database, HardDrive, Server } from 'lucide-react'
import { api } from '../services/api'
import { formatTimestamp } from '../utils/formatters'
import { PageHeader } from '../components/common/PageHeader'
import { MetricCard } from '../components/common/MetricCard'
import { StatusBadge } from '../components/common/SeverityBadge'

interface SystemHealthPayload {
  backend_status: string
  database_status: string
  websocket_connections: { total: number; monitoring: number; alerts: number; dashboard: number }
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

  return (
    <div className="space-y-5">
      <PageHeader
        title="System Health & Diagnostics"
        subtitle="Real-time telemetry across backend, database, packet capture worker, WebSockets, AI model manager, and host hardware"
      />

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3.5">
        <MetricCard
          label="Backend & Database"
          value={`${h?.backend_status || '—'} / ${h?.database_status || '—'}`}
          icon={Database}
          tone={h?.database_status === 'CONNECTED' ? 'success' : 'critical'}
          loading={healthQ.isLoading}
        />
        <MetricCard
          label={`CPU Utilization (${m?.cpu_cores ?? '—'} cores)`}
          value={m ? `${m.cpu_percent.toFixed(1)}%` : '—'}
          icon={Cpu}
          tone="accent"
          loading={metricsQ.isLoading}
        />
        <MetricCard
          label="Memory Usage"
          value={m ? `${m.memory_percent.toFixed(1)}%` : '—'}
          description={m ? `${m.memory_used_mb.toFixed(0)} / ${m.memory_total_mb.toFixed(0)} MB` : undefined}
          icon={HardDrive}
          tone="cyan"
          loading={metricsQ.isLoading}
        />
        <MetricCard
          label="WebSocket Clients"
          value={h?.websocket_connections?.total ?? 0}
          description={`Capture: ${h?.capture_worker?.health || 'IDLE'}`}
          icon={Activity}
          tone="success"
        />
      </div>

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
