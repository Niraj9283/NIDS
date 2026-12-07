import React, { useMemo, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Network, RefreshCw } from 'lucide-react'
import { api } from '../services/api'
import { formatBytes, formatDurationUs, formatTimestamp } from '../utils/formatters'
import { PageHeader } from '../components/common/PageHeader'
import { FilterDropdown, SearchBar } from '../components/common/Controls'
import { DataTable } from '../components/tables/DataTable'
import { EmptyState } from '../components/common/EmptyState'
import { LoadingSkeleton } from '../components/common/LoadingSkeleton'
import type { NetworkFlowItem } from '../types'

export const NetworkFlows: React.FC = () => {
  const [search, setSearch] = useState('')
  const [protocol, setProtocol] = useState('')

  const flowsQ = useQuery({
    queryKey: ['monitoring-flows-list'],
    queryFn: async () => (await api.get<{ items: NetworkFlowItem[] }>('/api/monitoring/flows?limit=150')).data.items,
    refetchInterval: 8000,
  })

  const filtered = useMemo(() => {
    const items = flowsQ.data || []
    return items.filter((f) => {
      if (protocol && f.protocol.toUpperCase() !== protocol) return false
      if (search.trim()) {
        const s = search.trim().toLowerCase()
        return (
          f.source_ip.toLowerCase().includes(s) ||
          f.destination_ip.toLowerCase().includes(s) ||
          String(f.destination_port).includes(s)
        )
      }
      return true
    })
  }, [flowsQ.data, protocol, search])

  return (
    <div className="space-y-5">
      <PageHeader
        title="Network Flows"
        subtitle="Bidirectional 5-tuple aggregated flow records extracted by SentinelX FlowExtractor"
        actions={
          <button onClick={() => flowsQ.refetch()} className="soc-btn-secondary">
            <RefreshCw className="w-3.5 h-3.5" /> Refresh
          </button>
        }
      />

      <div className="soc-card p-3 flex flex-wrap items-center gap-3">
        <SearchBar
          value={search}
          onChange={setSearch}
          placeholder="Filter by IP address or port..."
          className="flex-1 min-w-[220px]"
        />
        <FilterDropdown
          value={protocol}
          onChange={setProtocol}
          ariaLabel="Protocol filter"
          options={[
            { label: 'All Protocols', value: '' },
            { label: 'TCP', value: 'TCP' },
            { label: 'UDP', value: 'UDP' },
            { label: 'ICMP', value: 'ICMP' },
          ]}
        />
        <div className="text-[12px] text-[#6B7280] flex items-center gap-1.5 ml-auto">
          <Network className="w-3.5 h-3.5" />
          <span>{filtered.length} flows</span>
        </div>
      </div>

      {flowsQ.isLoading ? (
        <LoadingSkeleton rows={6} />
      ) : filtered.length > 0 ? (
        <DataTable
          rows={filtered}
          rowKey={(r) => r.id}
          columns={[
            { key: 'time', header: 'Captured', render: (r) => <span className="text-[12px] text-[#9CA3AF]">{formatTimestamp(r.captured_at)}</span> },
            { key: 'src', header: 'Source IP : Port', render: (r) => <span className="font-mono text-[12px]">{r.source_ip}:{r.source_port}</span> },
            { key: 'dst', header: 'Destination IP : Port', render: (r) => <span className="font-mono text-[12px]">{r.destination_ip}:{r.destination_port}</span> },
            { key: 'proto', header: 'Protocol', render: (r) => <span className="text-[12px] font-medium">{r.protocol}</span> },
            { key: 'pkts', header: 'Packets', render: (r) => <span className="font-mono text-[12px]">{r.packet_count}</span> },
            { key: 'bytes', header: 'Bytes', render: (r) => <span className="font-mono text-[12px]">{formatBytes(r.total_bytes)}</span> },
            { key: 'dur', header: 'Duration', render: (r) => <span className="font-mono text-[12px]">{formatDurationUs(r.duration_us)}</span> },
            {
              key: 'srcType',
              header: 'Source Type',
              render: (r) => (
                <span className={`text-[11px] ${r.is_synthetic_sample ? 'text-[#FCD34D]' : 'text-[#6EE7B7]'}`}>
                  {r.is_synthetic_sample ? 'Sample Replay' : 'Captured / Analyzed'}
                </span>
              ),
            },
          ]}
        />
      ) : (
        <EmptyState
          title="No Network Flows Recorded"
          message="Captured or inspected network flows will appear here with 5-tuple metadata and byte/duration statistics."
        />
      )}
    </div>
  )
}
