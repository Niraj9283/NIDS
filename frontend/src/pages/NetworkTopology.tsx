import React, { useMemo, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Network } from 'lucide-react'
import { api, extractErrorMessage } from '../services/api'
import { PageHeader } from '../components/common/PageHeader'
import { FilterDropdown, TimeRangeSelector } from '../components/common/Controls'
import { EmptyState, ErrorBanner } from '../components/common/EmptyState'
import { LoadingSkeleton } from '../components/common/LoadingSkeleton'

interface GraphNode {
  id: string
  label: string
  type: 'HOST' | 'IP' | 'SERVICE' | 'INCIDENT' | 'THREAT_CLUSTER'
  suspicious: boolean
  risk_score: number
}

interface GraphEdge {
  source: string
  target: string
  type: string
  timestamp?: string | null
  evidence: string
}

export const NetworkTopology: React.FC = () => {
  const [windowMin, setWindowMin] = useState('120')
  const [incidentFilter, setIncidentFilter] = useState('')
  const [selectedNode, setSelectedNode] = useState<GraphNode | null>(null)
  const [selectedEdge, setSelectedEdge] = useState<GraphEdge | null>(null)

  const incidentsQ = useQuery({
    queryKey: ['topology-incidents'],
    queryFn: async () => (await api.get<{ items: Array<{ id: number; incident_code: string }> }>('/api/incidents?page=1&page_size=25')).data.items,
  })

  const topoQ = useQuery({
    queryKey: ['network-topology', windowMin, incidentFilter],
    queryFn: async () => {
      const qs = new URLSearchParams({ window_minutes: windowMin })
      if (incidentFilter) qs.set('incident_id', incidentFilter)
      return (await api.get<{ node_count: number; edge_count: number; nodes: GraphNode[]; edges: GraphEdge[] }>(`/api/campaigns/topology?${qs}`)).data
    },
  })

  const allNodes = topoQ.data?.nodes || []
  const allEdges = topoQ.data?.edges || []
  const MAX_RENDERED_NODES = 60
  const nodes = useMemo(() => {
    if (allNodes.length <= MAX_RENDERED_NODES) return allNodes
    return [...allNodes]
      .sort((a, b) => Number(b.suspicious) - Number(a.suspicious) || b.risk_score - a.risk_score)
      .slice(0, MAX_RENDERED_NODES)
  }, [allNodes])
  const visibleIds = useMemo(() => new Set(nodes.map((n) => n.id)), [nodes])
  const edges = useMemo(
    () => allEdges.filter((e) => visibleIds.has(e.source) && visibleIds.has(e.target)).slice(0, 200),
    [allEdges, visibleIds]
  )

  // Deterministic circular layout for SVG rendering
  const positions = useMemo(() => {
    const map: Record<string, { x: number; y: number }> = {}
    const cx = 380
    const cy = 220
    const r = 170
    nodes.forEach((n, idx) => {
      const angle = (2 * Math.PI * idx) / Math.max(1, nodes.length)
      map[n.id] = {
        x: cx + r * Math.cos(angle),
        y: cy + r * Math.sin(angle),
      }
    })
    return map
  }, [nodes])

  const nodeColor = (n: GraphNode) => {
    if (n.type === 'INCIDENT') return '#F43F5E'
    if (n.type === 'THREAT_CLUSTER') return '#FBBF24'
    if (n.suspicious) return '#FB7185'
    if (n.type === 'SERVICE') return '#7C86E8'
    return '#2DD4BF'
  }

  return (
    <div className="space-y-5">
      <PageHeader
        title="Temporal Network Topology"
        subtitle="Interactive entity relationship graph across hosts, IPs, services, incidents, and threat clusters"
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <FilterDropdown
              value={incidentFilter}
              onChange={setIncidentFilter}
              options={[
                { label: 'All Incidents', value: '' },
                ...(incidentsQ.data || []).map((inc) => ({ label: inc.incident_code, value: String(inc.id) })),
              ]}
            />
            <TimeRangeSelector
              value={windowMin}
              onChange={setWindowMin}
              options={[
                { label: '15m', value: '15' },
                { label: '1h', value: '60' },
                { label: '2h', value: '120' },
                { label: '24h', value: '1440' },
              ]}
            />
          </div>
        }
      />

      {topoQ.isError && (
        <ErrorBanner
          message={extractErrorMessage(topoQ.error, 'Failed to load network topology')}
          onRetry={() => topoQ.refetch()}
        />
      )}

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="lg:col-span-2 soc-card p-4">
          <div className="flex items-center justify-between mb-3 text-[12px] text-[#9CA3AF]">
            <span className="flex items-center gap-1.5 font-medium text-[#ECEEF2]">
              <Network className="w-4 h-4 text-[#2DD4BF]" /> Entity Graph ({nodes.length}
              {allNodes.length > nodes.length ? ` of ${allNodes.length} aggregated` : ''} nodes, {edges.length} edges)
            </span>
            <span>Click a node or edge to inspect evidence</span>
          </div>

          {topoQ.isLoading ? (
            <LoadingSkeleton rows={6} />
          ) : nodes.length > 0 ? (
            <svg viewBox="0 0 760 440" className="w-full h-[420px] bg-[#0B0C0F] rounded-lg border border-[#232732]">
              <defs>
                <marker id="topo-arrow" viewBox="0 0 10 10" refX="14" refY="5" markerWidth="5" markerHeight="5" orient="auto-start-reverse">
                  <path d="M 0 1 L 10 5 L 0 9 z" fill="#64748B" />
                </marker>
              </defs>
              {edges.map((e, idx) => {
                const p1 = positions[e.source]
                const p2 = positions[e.target]
                if (!p1 || !p2) return null
                const isSusp = e.type === 'SUSPICIOUS_COMMUNICATION' || e.type === 'SHARED_INDICATOR'
                return (
                  <line
                    key={idx}
                    x1={p1.x}
                    y1={p1.y}
                    x2={p2.x}
                    y2={p2.y}
                    stroke={isSusp ? '#F43F5E' : '#334155'}
                    strokeWidth={selectedEdge === e ? 2.5 : 1.3}
                    strokeOpacity={0.75}
                    markerEnd="url(#topo-arrow)"
                    className="cursor-pointer"
                    onClick={() => {
                      setSelectedEdge(e)
                      setSelectedNode(null)
                    }}
                  />
                )
              })}
              {nodes.map((n) => {
                const p = positions[n.id]
                if (!p) return null
                return (
                  <g
                    key={n.id}
                    className="cursor-pointer"
                    onClick={() => {
                      setSelectedNode(n)
                      setSelectedEdge(null)
                    }}
                  >
                    <circle
                      cx={p.x}
                      cy={p.y}
                      r={n.suspicious ? 11 : 8}
                      fill={nodeColor(n)}
                      stroke={selectedNode?.id === n.id ? '#FFFFFF' : '#0B0C0F'}
                      strokeWidth={2}
                    />
                    <text x={p.x} y={p.y + 20} textAnchor="middle" fill="#9CA3AF" fontSize="10" fontFamily="monospace">
                      {n.label.length > 18 ? `${n.label.slice(0, 16)}..` : n.label}
                    </text>
                  </g>
                )
              })}
            </svg>
          ) : (
            <EmptyState title="No Graph Entities" message="Traffic flows, incidents, and clusters in the selected window will appear here." />
          )}
        </div>

        <div className="soc-card p-4 space-y-3 text-[12px]">
          <h2 className="text-[14px] font-semibold text-[#ECEEF2]">Inspector</h2>
          {selectedNode ? (
            <div className="space-y-2">
              <div className="font-mono text-[#2DD4BF] font-semibold">{selectedNode.label}</div>
              <div>Type: <span className="font-mono text-[#ECEEF2]">{selectedNode.type}</span></div>
              <div>Suspicious: <span className="font-mono">{selectedNode.suspicious ? 'YES' : 'NO'}</span></div>
              <div>Max Risk Score: <span className="font-mono">{selectedNode.risk_score}</span></div>
            </div>
          ) : selectedEdge ? (
            <div className="space-y-2">
              <div className="font-mono text-[#F43F5E] font-semibold">{selectedEdge.type}</div>
              <div className="text-[#9CA3AF]">{selectedEdge.source} → {selectedEdge.target}</div>
              <div className="p-2.5 rounded bg-[#111318] border border-[#232732] text-[#ECEEF2]">{selectedEdge.evidence}</div>
            </div>
          ) : (
            <p className="text-[#6B7280]">Select any node or edge in the topology graph to inspect its relationships and supporting evidence.</p>
          )}
        </div>
      </div>
    </div>
  )
}
