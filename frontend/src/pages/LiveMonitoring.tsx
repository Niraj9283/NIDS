import React, { useCallback, useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { Activity, Cpu, FileUp, Gauge, Pause, Play, RefreshCw, Square, Waves } from 'lucide-react'
import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import { api, extractErrorMessage } from '../services/api'
import { useAuth } from '../context/AuthContext'
import { useToast } from '../components/common/ToastContext'
import { useWebSocket, type WebSocketMessage } from '../hooks/useWebSocket'
import { formatBytes } from '../utils/formatters'
import { PageHeader } from '../components/common/PageHeader'
import { MetricCard } from '../components/common/MetricCard'
import { ChartContainer } from '../components/charts/ChartContainer'
import { EmptyState, ErrorBanner } from '../components/common/EmptyState'
import { LiveStatusIndicator, PredictionBadge, SeverityBadge } from '../components/common/SeverityBadge'
import { DataTable } from '../components/tables/DataTable'
import type { ActiveFlowItem, DetectionRecord, MonitoringStatus, NetworkInterfaceInfo } from '../types'

interface LiveTick {
  time: string
  packets: number
  bytesKB: number
}

export const LiveMonitoring: React.FC = () => {
  const { isSecurityAdmin: isAdmin } = useAuth()
  const { notify } = useToast()
  const queryClient = useQueryClient()
  const [selectedIface, setSelectedIface] = useState('')
  const [bpfFilter, setBpfFilter] = useState('')
  const [useSampleMode, setUseSampleMode] = useState(false)
  const [pcapFile, setPcapFile] = useState<File | null>(null)
  const [replaySpeed, setReplaySpeed] = useState('1')
  const [uploadingPcap, setUploadingPcap] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [liveEvents, setLiveEvents] = useState<DetectionRecord[]>([])
  const [ticks, setTicks] = useState<LiveTick[]>([])

  const interfacesQ = useQuery({
    queryKey: ['monitoring-interfaces'],
    queryFn: async () =>
      (
        await api.get<{
          interfaces: NetworkInterfaceInfo[]
          environment?: { capture_ready: boolean; reason?: string | null }
        }>('/api/monitoring/interfaces')
      ).data,
  })

  const activeFlowsQ = useQuery({
    queryKey: ['monitoring-active-flows'],
    queryFn: async () => (await api.get<{ items: ActiveFlowItem[] }>('/api/monitoring/active-flows')).data.items,
    refetchInterval: 3000,
  })

  const statusQ = useQuery({
    queryKey: ['monitoring-status'],
    queryFn: async () => {
      const st = (await api.get<MonitoringStatus>('/api/monitoring/status')).data
      if (st.status === 'RUNNING') {
        setTicks((prev) => [
          ...prev.slice(-29),
          {
            time: new Date().toLocaleTimeString([], { hour12: false, minute: '2-digit', second: '2-digit' }),
            packets: st.total_packets,
            bytesKB: Math.round(st.total_bytes / 1024),
          },
        ])
      }
      return st
    },
    refetchInterval: 2500,
  })

  const handleWsEvent = useCallback(
    (msg: WebSocketMessage<{ flow?: DetectionRecord }>) => {
      if (msg.event === 'flow_detected' && msg.data?.flow) {
        setLiveEvents((prev) => [msg.data!.flow!, ...prev].slice(0, 60))
        queryClient.invalidateQueries({ queryKey: ['monitoring-status'] })
      }
    },
    [queryClient]
  )

  const { connected } = useWebSocket('monitoring', handleWsEvent, true)

  const runControl = async (action: 'start' | 'pause' | 'resume' | 'stop' | 'switch') => {
    setError(null)
    try {
      if (action === 'start') {
        const iface = selectedIface || interfacesQ.data?.interfaces?.[0]?.name || ''
        await api.post('/api/monitoring/start', {
          interface: useSampleMode ? 'SAMPLE_DATASET_REPLAY' : iface,
          use_sample_mode: useSampleMode,
          bpf_filter: useSampleMode ? null : bpfFilter.trim() || null,
        })
        notify({
          type: 'success',
          title: 'Monitoring Started',
          message: useSampleMode ? 'Synthetic demonstration active' : `Capturing on ${iface}`,
        })
      } else if (action === 'switch') {
        const iface = selectedIface || interfacesQ.data?.interfaces?.[0]?.name || ''
        await api.post('/api/monitoring/switch-interface', {
          interface: iface,
          bpf_filter: bpfFilter.trim() || null,
        })
        notify({ type: 'info', title: 'Interface Switched', message: iface })
      } else {
        await api.post(`/api/monitoring/${action}`)
        notify({ type: 'info', title: `Monitoring ${action.toUpperCase()}` })
      }
      queryClient.invalidateQueries({ queryKey: ['monitoring-status'] })
      queryClient.invalidateQueries({ queryKey: ['monitoring-active-flows'] })
      queryClient.invalidateQueries({ queryKey: ['topbar-monitoring-status'] })
    } catch (err) {
      setError(extractErrorMessage(err, `Failed to ${action} monitoring`))
    }
  }

  const startPcapReplay = async () => {
    if (!pcapFile) {
      setError('Select a .pcap or .pcapng file first.')
      return
    }
    setError(null)
    setUploadingPcap(true)
    try {
      const form = new FormData()
      form.append('file', pcapFile)
      await api.post(`/api/monitoring/replay-pcap?speed_multiplier=${replaySpeed}`, form, {
        headers: { 'Content-Type': 'multipart/form-data' },
      })
      notify({ type: 'success', title: 'PCAP Replay Started', message: pcapFile.name })
      queryClient.invalidateQueries({ queryKey: ['monitoring-status'] })
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to start PCAP replay'))
    } finally {
      setUploadingPcap(false)
    }
  }

  const st = statusQ.data
  const health = st?.capture_health
  const ifaceList = interfacesQ.data?.interfaces || []
  const envInfo = interfacesQ.data?.environment
  const selectedInfo = ifaceList.find((i) => i.name === selectedIface)
  const modeLabel =
    st?.data_source === 'LIVE_CAPTURE'
      ? 'LIVE CAPTURE'
      : st?.data_source === 'PCAP_REPLAY'
      ? 'PCAP REPLAY'
      : st?.data_source === 'SYNTHETIC_DEMO'
      ? 'SYNTHETIC DEMONSTRATION'
      : 'IDLE'

  return (
    <div className="space-y-5">
      <PageHeader
        title="Live Network Monitoring"
        subtitle="Packet capture worker, flow aggregation, and real-time AI inference stream"
        meta={
          st && (
            <div className="flex items-center gap-2">
              <span
                className={`px-2.5 py-0.5 rounded-full text-[11px] font-semibold border ${
                  modeLabel === 'LIVE CAPTURE'
                    ? 'bg-[#2DD4BF]/15 border-[#2DD4BF]/40 text-[#2DD4BF]'
                    : modeLabel === 'PCAP REPLAY'
                    ? 'bg-[#5E6AD2]/15 border-[#5E6AD2]/40 text-[#7C86E8]'
                    : modeLabel === 'SYNTHETIC DEMONSTRATION'
                    ? 'bg-[#FBBF24]/15 border-[#FBBF24]/40 text-[#FCD34D]'
                    : 'bg-[#15181E] border-[#232732] text-[#9CA3AF]'
                }`}
              >
                {modeLabel}
              </span>
              <LiveStatusIndicator status={st.status} mode={st.mode} />
              <span className="text-[11px] text-[#6B7280]">
                Health: {health?.health || 'IDLE'} | Stream: {connected ? 'Connected' : 'Reconnecting'}
              </span>
            </div>
          )
        }
      />

      {envInfo && !envInfo.capture_ready && envInfo.reason && (
        <div className="bg-[#15181E] border border-[#2F3543] text-[#9CA3AF] px-4 py-2.5 rounded-lg text-[12px]">
          <span className="font-semibold text-[#FCD34D]">Live Capture Prerequisite:</span> {envInfo.reason} PCAP Replay works without capture privileges.
        </div>
      )}

      {st?.is_synthetic_sample && (
        <div className="bg-[#FBBF24]/10 border border-[#FBBF24]/30 text-[#FCD34D] px-4 py-2.5 rounded-lg text-[12px]">
          SYNTHETIC DEMONSTRATION Mode is active. Events shown below originate from synthetic sample flows and are never mixed with live telemetry.
        </div>
      )}

      {error && <ErrorBanner message={error} onDismiss={() => setError(null)} />}
      {st?.last_error && <ErrorBanner message={`Capture Worker Error: ${st.last_error}`} />}

      {/* Control Panel */}
      <div className="soc-card p-4 space-y-4">
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-end">
          <div className="lg:col-span-4">
            <label className="block text-[12px] font-medium text-[#9CA3AF] mb-1.5">Network Interface</label>
            <select
              value={selectedIface}
              onChange={(e) => setSelectedIface(e.target.value)}
              disabled={useSampleMode}
              className="soc-input w-full"
            >
              <option value="">Select network interface...</option>
              {ifaceList.map((iface) => (
                <option key={iface.name} value={iface.name}>
                  {iface.name} {iface.ipv4 ? `(${iface.ipv4})` : ''} [{iface.status || (iface.is_up ? 'UP' : 'DOWN')}] {iface.capture_available ? '' : '• Restricted'}
                </option>
              ))}
            </select>
            {selectedInfo && (
              <div className="text-[11px] text-[#6B7280] mt-1 font-mono space-y-0.5">
                <div>
                  IPv4: {selectedInfo.ipv4 || 'N/A'} | IPv6: {selectedInfo.ipv6 || 'N/A'} | MAC: {selectedInfo.mac || 'N/A'}
                </div>
                <div>
                  Permissions: {selectedInfo.capture_permissions || 'UNKNOWN'} | Speed: {selectedInfo.speed_mbps} Mbps
                </div>
              </div>
            )}
          </div>

          <div className="lg:col-span-4 space-y-2">
            <div>
              <label className="block text-[12px] font-medium text-[#9CA3AF] mb-1">BPF Capture Filter (optional)</label>
              <input
                type="text"
                value={bpfFilter}
                onChange={(e) => setBpfFilter(e.target.value)}
                disabled={useSampleMode}
                placeholder="e.g. tcp port 443 or udp port 53"
                className="soc-input w-full font-mono text-[12px]"
              />
            </div>
            <label className="flex items-center gap-2 text-[12px] text-[#9CA3AF] cursor-pointer">
              <input
                type="checkbox"
                checked={useSampleMode}
                onChange={(e) => setUseSampleMode(e.target.checked)}
                disabled={st?.status === 'RUNNING' || st?.status === 'PAUSED'}
                className="rounded border-[#2F3543] bg-[#0B0C0F]"
              />
              <span>Synthetic Demonstration Mode (sample CSV replay)</span>
            </label>
          </div>

          <div className="lg:col-span-4 flex flex-wrap items-center justify-end gap-2">
            {isAdmin ? (
              <>
                <button
                  onClick={() => runControl('start')}
                  disabled={st?.status === 'RUNNING' || st?.status === 'PAUSED'}
                  className="soc-btn-primary"
                >
                  <Play className="w-3.5 h-3.5" /> Start
                </button>
                {st?.status === 'RUNNING' && st?.mode === 'LIVE' && selectedIface && selectedIface !== st.interface && (
                  <button onClick={() => runControl('switch')} className="soc-btn-secondary">
                    <RefreshCw className="w-3.5 h-3.5" /> Switch NIC
                  </button>
                )}
                {st?.status === 'RUNNING' && (
                  <button onClick={() => runControl('pause')} className="soc-btn-secondary">
                    <Pause className="w-3.5 h-3.5" /> Pause
                  </button>
                )}
                {st?.status === 'PAUSED' && (
                  <button onClick={() => runControl('resume')} className="soc-btn-primary">
                    <Play className="w-3.5 h-3.5" /> Resume
                  </button>
                )}
                <button
                  onClick={() => runControl('stop')}
                  disabled={st?.status !== 'RUNNING' && st?.status !== 'PAUSED'}
                  className="soc-btn-danger"
                >
                  <Square className="w-3.5 h-3.5" /> Stop
                </button>
              </>
            ) : (
              <span className="text-[12px] text-[#6B7280]">Security Admin privileges required to control capture.</span>
            )}
          </div>
        </div>

        {/* PCAP Replay Controls */}
        {isAdmin && (
          <div className="pt-3 border-t border-[#232732] flex flex-wrap items-center justify-between gap-3 text-[12px]">
            <div className="flex flex-wrap items-center gap-3">
              <span className="font-medium text-[#ECEEF2]">PCAP / PCAPNG Replay:</span>
              <input
                type="file"
                accept=".pcap,.pcapng"
                onChange={(e) => setPcapFile(e.target.files?.[0] || null)}
                className="text-[12px] text-[#9CA3AF]"
              />
              <select
                value={replaySpeed}
                onChange={(e) => setReplaySpeed(e.target.value)}
                className="soc-input py-1 px-2 text-[12px]"
              >
                <option value="1">1x Speed</option>
                <option value="5">5x Speed</option>
                <option value="10">10x Speed</option>
                <option value="0">Max Speed</option>
              </select>
              <button
                onClick={startPcapReplay}
                disabled={uploadingPcap || st?.status === 'RUNNING' || st?.status === 'PAUSED'}
                className="soc-btn-secondary"
              >
                <FileUp className="w-3.5 h-3.5" />
                {uploadingPcap ? 'Uploading...' : 'Replay PCAP'}
              </button>
            </div>
            {st?.mode === 'PCAP_REPLAY' && st.replay && (
              <div className="text-[11px] font-mono text-[#7C86E8]">
                {st.replay.filename}: {st.replay.processed_packets}/{st.replay.total_packets} pkts ({st.replay.progress_pct}%)
              </div>
            )}
          </div>
        )}
      </div>

      {/* 6 Live Metrics */}
      <div className="grid grid-cols-2 sm:grid-cols-3 xl:grid-cols-6 gap-3.5">
        <MetricCard label="Packets Captured" value={(st?.total_packets ?? 0).toLocaleString()} icon={Activity} tone="cyan" />
        <MetricCard label="Bytes Captured" value={formatBytes(st?.total_bytes ?? 0)} icon={Waves} tone="accent" />
        <MetricCard label="Active Flows" value={st?.active_flows ?? 0} icon={Gauge} tone="success" />
        <MetricCard label="Packets / sec" value={health?.packets_per_second ?? 0} icon={Activity} tone="accent" />
        <MetricCard label="Capture Duration" value={`${st?.uptime_seconds ?? 0}s`} icon={Cpu} tone="cyan" />
        <MetricCard
          label="Dropped / Malformed"
          value={`${st?.packets_dropped_overflow ?? 0} / ${st?.malformed_packets ?? 0}`}
          icon={Square}
          tone={(st?.packets_dropped_overflow ?? 0) > 0 ? 'warning' : 'success'}
        />
      </div>

      {/* Live Updating Chart & Real-Time Event Feed */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-4">
        <ChartContainer title="Live Capture Throughput" subtitle="Cumulative packets observed during active session">
          {ticks.length > 0 ? (
            <div className="h-60 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={ticks}>
                  <defs>
                    <linearGradient id="gradThroughput" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#2DD4BF" stopOpacity={0.3} />
                      <stop offset="95%" stopColor="#2DD4BF" stopOpacity={0.02} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" stroke="#232732" vertical={false} />
                  <XAxis dataKey="time" stroke="#6B7280" tick={{ fontSize: 11, fill: '#6B7280' }} />
                  <YAxis stroke="#6B7280" tick={{ fontSize: 11, fill: '#6B7280' }} />
                  <Tooltip contentStyle={{ backgroundColor: '#1C2028', borderColor: '#2F3543', borderRadius: '6px', fontSize: 12, color: '#ECEEF2' }} />
                  <Area type="monotone" dataKey="packets" stroke="#2DD4BF" strokeWidth={1.75} fill="url(#gradThroughput)" name="Packets" />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <EmptyState
              title="Capture Idle"
              message="Start monitoring to plot real-time packet throughput."
            />
          )}
        </ChartContainer>

        <div className="xl:col-span-2 space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-[14px] font-semibold text-[#ECEEF2]">Real-Time Flow Event Feed</h2>
            <span className="text-[11px] text-[#6B7280]">{liveEvents.length} events buffered</span>
          </div>
          {liveEvents.length > 0 ? (
            <DataTable
              compact
              rows={liveEvents}
              rowKey={(_, idx) => idx}
              columns={[
                { key: 'src', header: 'Source IP', render: (r) => <span className="font-mono text-[12px]">{r.source_ip}</span> },
                { key: 'dst', header: 'Destination', render: (r) => <span className="font-mono text-[12px]">{r.destination_ip}:{r.destination_port}</span> },
                { key: 'proto', header: 'Proto', render: (r) => <span className="text-[12px]">{r.protocol}</span> },
                { key: 'pred', header: 'Status', render: (r) => <PredictionBadge prediction={r.prediction} /> },
                { key: 'cat', header: 'Category', render: (r) => <span className="text-[12px]">{r.attack_category}</span> },
                { key: 'risk', header: 'Risk', render: (r) => <span className="font-mono font-semibold text-[12px]">{r.risk_score}</span> },
                { key: 'sev', header: 'Severity', render: (r) => <SeverityBadge severity={r.severity} /> },
                {
                  key: 'origin',
                  header: 'Origin',
                  render: (r) => (
                    <span className={`text-[11px] ${r.is_synthetic_sample ? 'text-[#FCD34D]' : 'text-[#6EE7B7]'}`}>
                      {r.is_synthetic_sample ? 'Sample' : 'Live'}
                    </span>
                  ),
                },
              ]}
            />
          ) : (
            <EmptyState
              title="Awaiting Flow Events"
              message="Completed bidirectional flows processed by the detection engine will stream here automatically."
            />
          )}
        </div>
      </div>
      {/* Active Flow Table */}
      <div className="soc-card p-4 space-y-3">
        <div className="flex items-center justify-between">
          <h2 className="text-[14px] font-semibold text-[#ECEEF2]">Active Bidirectional Flows</h2>
          <span className="text-[11px] text-[#6B7280]">
            Queue Util: {health?.queue_utilization_pct ?? 0}% | Evicted: {st?.evicted_flows ?? 0}
          </span>
        </div>
        {(activeFlowsQ.data || []).length > 0 ? (
          <DataTable
            compact
            rows={activeFlowsQ.data || []}
            rowKey={(r, idx) => `${r.source_ip}-${r.destination_ip}-${r.source_port}-${r.destination_port}-${idx}`}
            columns={[
              { key: 'src', header: 'Source', render: (r) => <span className="font-mono text-[12px]">{r.source_ip}:{r.source_port}</span> },
              { key: 'dst', header: 'Destination', render: (r) => <span className="font-mono text-[12px]">{r.destination_ip}:{r.destination_port}</span> },
              { key: 'proto', header: 'Protocol', render: (r) => <span className="text-[12px]">{r.protocol}</span> },
              { key: 'pkts', header: 'Packets', render: (r) => <span className="font-mono text-[12px]">{r.packet_count}</span> },
              { key: 'bytes', header: 'Bytes', render: (r) => <span className="font-mono text-[12px]">{formatBytes(r.total_bytes)}</span> },
              { key: 'dur', header: 'Duration', render: (r) => <span className="font-mono text-[12px]">{Math.round(r.duration_us / 1000)} ms</span> },
              { key: 'retx', header: 'Retrans', render: (r) => <span className="font-mono text-[12px]">{r.retransmissions}</span> },
            ]}
          />
        ) : (
          <EmptyState title="No Active Flows" message="In-progress bidirectional flows will appear here during capture or PCAP replay." />
        )}
      </div>
    </div>
  )
}
