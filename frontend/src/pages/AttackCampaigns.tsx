import React, { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { GitMerge, Layers, ShieldAlert } from 'lucide-react'
import { api, extractErrorMessage } from '../services/api'
import { formatTimestamp } from '../utils/formatters'
import { PageHeader } from '../components/common/PageHeader'
import { MetricCard } from '../components/common/MetricCard'
import { TimeRangeSelector } from '../components/common/Controls'
import { DataTable } from '../components/tables/DataTable'
import { DetailDrawer } from '../components/common/DetailDrawer'
import { EmptyState, ErrorBanner } from '../components/common/EmptyState'
import { LoadingSkeleton } from '../components/common/LoadingSkeleton'

interface CampaignItem {
  campaign_id: string
  pattern: string
  title: string
  campaign_risk_score: number
  related_hosts: string[]
  attack_progression: string[]
  event_count: number
  related_incidents: string[]
  threat_intel_matches: string[]
  behavioural_evidence: string[]
  evidence_relationships: string[]
  first_seen?: string | null
  last_seen?: string | null
  event_sequence: Array<{
    id: number
    source_ip: string
    destination_ip: string
    destination_port: number
    protocol: string
    attack_category: string
    risk_score: number
    timestamp?: string | null
  }>
}

export const AttackCampaigns: React.FC = () => {
  const [windowMin, setWindowMin] = useState('120')
  const [selected, setSelected] = useState<CampaignItem | null>(null)

  const q = useQuery({
    queryKey: ['attack-campaigns', windowMin],
    queryFn: async () =>
      (await api.get<{ total_campaigns: number; campaigns: CampaignItem[] }>(`/api/campaigns?window_minutes=${windowMin}`)).data,
    refetchInterval: 15000,
  })

  const campaigns = q.data?.campaigns || []
  const maxRisk = campaigns.reduce((m, c) => Math.max(m, c.campaign_risk_score), 0)
  const totalHosts = new Set(campaigns.flatMap((c) => c.related_hosts)).size

  return (
    <div className="space-y-5">
      <PageHeader
        title="Attack Campaign Correlation"
        subtitle="Multi-stage coordinated activity across hosts, subnets, protocols, threat intel, and behavioural anomalies"
        actions={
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
        }
      />

      {q.isError && <ErrorBanner message={extractErrorMessage(q.error, 'Failed to load correlated campaigns')} />}

      <div className="grid grid-cols-1 sm:grid-cols-3 gap-3.5">
        <MetricCard label="Correlated Campaigns" value={q.data?.total_campaigns ?? 0} icon={GitMerge} tone="high" loading={q.isLoading} />
        <MetricCard label="Hosts Involved" value={totalHosts} icon={Layers} tone="cyan" loading={q.isLoading} />
        <MetricCard label="Peak Campaign Risk" value={maxRisk} icon={ShieldAlert} tone="critical" loading={q.isLoading} />
      </div>

      {q.isLoading ? (
        <LoadingSkeleton rows={5} />
      ) : campaigns.length > 0 ? (
        <DataTable
          rows={campaigns}
          rowKey={(c) => c.campaign_id}
          onRowClick={(c) => setSelected(c)}
          columns={[
            { key: 'title', header: 'Campaign', render: (c) => <span className="font-medium text-[#ECEEF2]">{c.title}</span> },
            { key: 'pat', header: 'Pattern', render: (c) => <span className="font-mono text-[11px] text-[#7C86E8]">{c.pattern}</span> },
            { key: 'hosts', header: 'Hosts', render: (c) => <span className="font-mono">{c.related_hosts.length}</span> },
            { key: 'ev', header: 'Events', render: (c) => <span className="font-mono">{c.event_count}</span> },
            { key: 'risk', header: 'Risk', render: (c) => <span className="font-mono font-semibold text-[#FDA4AF]">{c.campaign_risk_score}</span> },
            { key: 'last', header: 'Last Seen', render: (c) => <span className="text-[11px] text-[#9CA3AF]">{formatTimestamp(c.last_seen)}</span> },
          ]}
        />
      ) : (
        <EmptyState
          title="No Coordinated Attack Campaigns"
          message="Isolated single events are not promoted to campaigns without multi-event corroborating evidence."
        />
      )}

      <DetailDrawer
        open={selected !== null}
        onClose={() => setSelected(null)}
        title={selected ? selected.title : ''}
        subtitle={selected ? `${selected.pattern} • Risk ${selected.campaign_risk_score}/100` : ''}
      >
        {selected && (
          <div className="space-y-4 text-[12px]">
            <div className="p-3 rounded bg-[#15181E] border border-[#232732] space-y-1.5">
              <div className="font-semibold text-[#ECEEF2]">Attack Progression</div>
              <div className="flex flex-wrap gap-2">
                {selected.attack_progression.map((st, idx) => (
                  <span key={idx} className="px-2 py-0.5 rounded bg-[#5E6AD2]/15 border border-[#5E6AD2]/40 text-[#7C86E8] text-[11px]">
                    {idx + 1}. {st}
                  </span>
                ))}
              </div>
            </div>

            <div className="p-3 rounded bg-[#15181E] border border-[#232732] space-y-1">
              <div className="font-semibold text-[#ECEEF2]">Evidence Relationships</div>
              {selected.evidence_relationships.map((ev, idx) => (
                <div key={idx} className="text-[#9CA3AF]">• {ev}</div>
              ))}
              {selected.behavioural_evidence.map((b, idx) => (
                <div key={`b-${idx}`} className="text-[#FCD34D]">• Behavioural: {b}</div>
              ))}
            </div>

            <div className="p-3 rounded bg-[#15181E] border border-[#232732] space-y-1.5">
              <div className="font-semibold text-[#ECEEF2]">Event Sequence ({selected.event_sequence.length})</div>
              <div className="space-y-1 max-h-64 overflow-y-auto">
                {selected.event_sequence.map((e) => (
                  <div key={e.id} className="flex justify-between text-[11px] font-mono bg-[#111318] px-2.5 py-1.5 rounded">
                    <span>{e.source_ip} → {e.destination_ip}:{e.destination_port} ({e.attack_category})</span>
                    <span className="text-[#9CA3AF]">{formatTimestamp(e.timestamp)}</span>
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}
      </DetailDrawer>
    </div>
  )
}
