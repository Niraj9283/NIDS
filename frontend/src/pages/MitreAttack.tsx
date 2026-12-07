import React, { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { ExternalLink } from 'lucide-react'
import { api } from '../services/api'
import { formatTimestamp } from '../utils/formatters'
import { PageHeader } from '../components/common/PageHeader'
import { DetailDrawer } from '../components/common/DetailDrawer'
import { EmptyState } from '../components/common/EmptyState'
import { SeverityBadge } from '../components/common/SeverityBadge'
import { ChartContainer } from '../components/charts/ChartContainer'
import { DistributionBarChart } from '../components/charts/TrafficCharts'

const MITRE_CATALOG = [
  { tactic: 'Initial Access', id: 'T1190', name: 'Exploit Public-Facing Application' },
  { tactic: 'Credential Access', id: 'T1110', name: 'Brute Force' },
  { tactic: 'Discovery', id: 'T1046', name: 'Network Service Discovery' },
  { tactic: 'Command and Control', id: 'T1071', name: 'Application Layer Protocol' },
  { tactic: 'Exfiltration', id: 'T1041', name: 'Exfiltration Over C2 Channel' },
  { tactic: 'Impact', id: 'T1498', name: 'Network Denial of Service' },
]

interface MitreOverviewPayload {
  tactic_distribution: Array<{ name: string; value: number }>
  techniques: Array<{
    technique_id: string
    technique_name: string
    tactic: string
    count: number
    reference: string
  }>
  recent_mappings: Array<{
    intrusion_log_id: number
    source_ip: string
    destination_ip: string
    severity: string
    technique_id: string
    technique_name: string
    tactic: string
    confidence_strength: string
    evidence_type: string
    reason: string
    reference: string
    detected_at: string
  }>
}

export const MitreAttack: React.FC = () => {
  const [selectedTechId, setSelectedTechId] = useState<string | null>(null)

  const q = useQuery({
    queryKey: ['mitre-overview'],
    queryFn: async () => (await api.get<MitreOverviewPayload>('/api/analytics/mitre')).data,
  })

  const activeCounts = new Map((q.data?.techniques || []).map((t) => [t.technique_id, t]))
  const relatedEvents = (q.data?.recent_mappings || []).filter((m) => m.technique_id === selectedTechId)

  return (
    <div className="space-y-5">
      <PageHeader
        title="MITRE ATT&CK Coverage & Evidence"
        subtitle="Interactive tactic-technique matrix highlighting only techniques backed by observed flow or classifier evidence"
      />

      {/* Interactive Matrix Grid */}
      <div className="soc-card p-4 space-y-3">
        <div className="flex items-center justify-between">
          <h2 className="text-[14px] font-semibold text-[#ECEEF2]">Supported Enterprise ATT&amp;CK Matrix</h2>
          <span className="text-[11px] text-[#6B7280]">Click an active technique to inspect supporting evidence</span>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6 gap-3">
          {MITRE_CATALOG.map((cell) => {
            const hit = activeCounts.get(cell.id)
            const active = Boolean(hit && hit.count > 0)
            return (
              <button
                key={cell.id}
                onClick={() => active && setSelectedTechId(cell.id)}
                disabled={!active}
                className={`text-left p-3 rounded-md border transition-colors ${
                  active
                    ? 'bg-[#5E6AD2]/15 border-[#5E6AD2]/45 hover:bg-[#5E6AD2]/20 cursor-pointer'
                    : 'bg-[#111318] border-[#232732] opacity-60 cursor-default'
                }`}
              >
                <div className="text-[10px] uppercase tracking-wider text-[#6B7280] font-semibold">{cell.tactic}</div>
                <div className="font-mono text-[12px] font-semibold text-[#2DD4BF] mt-1">{cell.id}</div>
                <div className="text-[12px] text-[#ECEEF2] font-medium mt-0.5 leading-snug">{cell.name}</div>
                <div className="mt-2 text-[11px] font-mono">
                  {active ? (
                    <span className="text-[#FDA4AF] font-semibold">{hit!.count} evidence hits</span>
                  ) : (
                    <span className="text-[#6B7280]">No evidence observed</span>
                  )}
                </div>
              </button>
            )
          })}
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <ChartContainer title="Tactic Distribution" subtitle="Observed & inferred detections by ATT&CK tactic">
          {q.data && q.data.tactic_distribution.length > 0 ? (
            <DistributionBarChart data={q.data.tactic_distribution} color="#5E6AD2" />
          ) : (
            <EmptyState title="No Tactic Activity" message="Tactic counts appear once supported detections are logged." />
          )}
        </ChartContainer>

        <div className="soc-card p-4 space-y-3">
          <h2 className="text-[14px] font-semibold text-[#ECEEF2]">Recent Mapping Evidence</h2>
          {q.data && q.data.recent_mappings.length > 0 ? (
            <div className="space-y-2 max-h-64 overflow-y-auto">
              {q.data.recent_mappings.slice(0, 12).map((m, idx) => (
                <div
                  key={idx}
                  onClick={() => setSelectedTechId(m.technique_id)}
                  className="p-2.5 rounded-md bg-[#111318] hover:bg-[#1C2028] border border-[#232732] cursor-pointer text-[12px] space-y-1"
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <SeverityBadge severity={m.severity} />
                      <span className="font-mono text-[#2DD4BF] font-semibold">{m.technique_id}</span>
                      <span className="text-[#ECEEF2] font-medium">{m.technique_name}</span>
                    </div>
                    <span className="text-[10px] px-1.5 py-0.5 rounded bg-[#1C2028] text-[#9CA3AF]">
                      {m.evidence_type}
                    </span>
                  </div>
                  <div className="text-[11px] text-[#9CA3AF] truncate">{m.reason}</div>
                </div>
              ))}
            </div>
          ) : (
            <EmptyState title="No Evidence Mappings" message="Unsupported detections are never mapped arbitrarily." />
          )}
        </div>
      </div>

      <DetailDrawer
        open={selectedTechId !== null}
        onClose={() => setSelectedTechId(null)}
        title={selectedTechId ? `Technique ${selectedTechId}` : ''}
        subtitle="Supporting telemetry & classifier evidence"
      >
        {selectedTechId && (
          <div className="space-y-3 text-[12px]">
            <a
              href={`https://attack.mitre.org/techniques/${selectedTechId}/`}
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1.5 text-[#A5B4FC] hover:underline font-medium"
            >
              Open MITRE ATT&amp;CK Reference <ExternalLink className="w-3.5 h-3.5" />
            </a>
            <div className="space-y-2">
              {relatedEvents.map((ev, i) => (
                <div key={i} className="p-3 rounded-md bg-[#15181E] border border-[#232732] space-y-1">
                  <div className="flex justify-between">
                    <span className="font-mono text-[#ECEEF2]">{ev.source_ip} → {ev.destination_ip}</span>
                    <span className="text-[#6B7280]">{formatTimestamp(ev.detected_at)}</span>
                  </div>
                  <div className="text-[#9CA3AF]">{ev.reason}</div>
                  <div className="text-[11px] text-[#2DD4BF]">
                    {ev.evidence_type} • Strength: {ev.confidence_strength}
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}
      </DetailDrawer>
    </div>
  )
}
