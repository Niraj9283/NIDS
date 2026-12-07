import React, { useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { Globe, Search } from 'lucide-react'
import { api, extractErrorMessage } from '../services/api'
import { useAuth } from '../context/AuthContext'
import { formatTimestamp } from '../utils/formatters'
import { PageHeader } from '../components/common/PageHeader'
import { EmptyState, ErrorBanner } from '../components/common/EmptyState'
import { StatusBadge } from '../components/common/SeverityBadge'
import { DataTable } from '../components/tables/DataTable'

interface ThreatLookupResult {
  ip_address: string
  scope: string
  configured: boolean
  provider: string
  external_lookup_skipped?: boolean
  reason?: string
  message?: string
  is_malicious?: boolean | null
  reputation_score?: number | null
  country?: string | null
  isp?: string | null
  local_intrusion_events?: number
}

export const ThreatIntelligence: React.FC = () => {
  const { isAnalystOrAdmin } = useAuth()
  const queryClient = useQueryClient()
  const [ip, setIp] = useState('')
  const [result, setResult] = useState<ThreatLookupResult | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [loading, setLoading] = useState(false)

  const statusQ = useQuery({
    queryKey: ['threat-intel-status'],
    queryFn: async () =>
      (await api.get<{ abuseipdb_configured: boolean; virustotal_configured: boolean }>('/api/threat-intelligence/status')).data,
  })

  const historyQ = useQuery({
    queryKey: ['threat-intel-history'],
    queryFn: async () =>
      (
        await api.get<{
          items: Array<{
            id: number
            ip_address: string
            provider: string
            is_malicious: boolean | null
            reputation_score: number | null
            country: string | null
            isp: string | null
            last_checked_at: string
          }>
        }>('/api/threat-intelligence/history')
      ).data,
  })

  const handleLookup = async (e: React.FormEvent) => {
    e.preventDefault()
    setError(null)
    setLoading(true)
    try {
      const res = await api.post<ThreatLookupResult>('/api/threat-intelligence/lookup', { ip_address: ip })
      setResult(res.data)
      queryClient.invalidateQueries({ queryKey: ['threat-intel-history'] })
    } catch (err) {
      setError(extractErrorMessage(err, 'Lookup failed'))
    } finally {
      setLoading(false)
    }
  }

  return (
    <div className="space-y-5">
      <PageHeader
        title="Threat Intelligence"
        subtitle="External IP reputation lookup with private-network privacy protection and response caching"
        meta={
          statusQ.data && (
            <div className="flex items-center gap-2 text-[11px]">
              <span className="px-2 py-0.5 rounded bg-[#15181E] border border-[#232732] text-[#9CA3AF]">
                AbuseIPDB: {statusQ.data.abuseipdb_configured ? 'Configured' : 'Not configured'}
              </span>
              <span className="px-2 py-0.5 rounded bg-[#15181E] border border-[#232732] text-[#9CA3AF]">
                VirusTotal: {statusQ.data.virustotal_configured ? 'Configured' : 'Not configured'}
              </span>
            </div>
          )
        }
      />

      {statusQ.data && !statusQ.data.abuseipdb_configured && !statusQ.data.virustotal_configured && (
        <div className="bg-[#FBBF24]/10 border border-[#FBBF24]/30 text-[#FCD34D] px-4 py-3 rounded-lg text-[12px]">
          Threat intelligence provider not configured. Set <code className="font-mono">ABUSEIPDB_API_KEY</code> or{' '}
          <code className="font-mono">VIRUSTOTAL_API_KEY</code> in <code className="font-mono">.env</code> to enable live external enrichment.
        </div>
      )}

      {error && <ErrorBanner message={error} onDismiss={() => setError(null)} />}

      <form onSubmit={handleLookup} className="soc-card p-4 flex flex-wrap gap-3 items-center">
        <div className="relative flex-1 min-w-[240px]">
          <Globe className="w-4 h-4 text-[#6B7280] absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            required
            value={ip}
            onChange={(e) => setIp(e.target.value)}
            placeholder="Lookup public IPv4 or IPv6 indicator (private IPs stay local)..."
            className="soc-input w-full pl-9 font-mono"
          />
        </div>
        <button type="submit" disabled={loading || !isAnalystOrAdmin} className="soc-btn-primary">
          <Search className="w-3.5 h-3.5" />
          {loading ? 'Checking...' : 'Check Indicator'}
        </button>
      </form>

      {result && (
        <div className="soc-card p-4 space-y-2 text-[12px]">
          <div className="flex items-center justify-between">
            <span className="text-[15px] font-semibold text-[#ECEEF2] font-mono">{result.ip_address}</span>
            <StatusBadge status={result.configured ? 'AVAILABLE' : 'NOT_TRAINED'} />
          </div>
          <div className="text-[#9CA3AF]">Scope: {result.scope} | Provider: {result.provider}</div>
          {result.reason && <div className="text-[#FCD34D]">{result.reason}</div>}
          {result.message && <div className="text-[#FCD34D]">{result.message}</div>}
          {result.reputation_score != null && (
            <div className="text-[#ECEEF2]">
              Reputation Score: <strong className="font-mono">{result.reputation_score}</strong> | Malicious:{' '}
              {result.is_malicious ? 'Yes' : 'No'} | Country: {result.country || 'N/A'} | ISP: {result.isp || 'N/A'}
            </div>
          )}
          {result.local_intrusion_events !== undefined && (
            <div className="text-[#6B7280]">Local SentinelX detections matching IP: {result.local_intrusion_events}</div>
          )}
        </div>
      )}

      <div className="space-y-3">
        <h2 className="text-[15px] font-semibold text-[#ECEEF2]">Indicator Lookup History</h2>
        {historyQ.data && historyQ.data.items.length > 0 ? (
          <DataTable
            rows={historyQ.data.items}
            rowKey={(r) => r.id}
            columns={[
              { key: 'ip', header: 'IP Indicator', render: (r) => <span className="font-mono text-[12px]">{r.ip_address}</span> },
              { key: 'prov', header: 'Provider', render: (r) => <span className="text-[12px]">{r.provider}</span> },
              { key: 'mal', header: 'Malicious', render: (r) => <span className="text-[12px]">{r.is_malicious ? 'Yes' : 'No'}</span> },
              { key: 'score', header: 'Score', render: (r) => <span className="font-mono text-[12px]">{r.reputation_score ?? '—'}</span> },
              { key: 'geo', header: 'Country / ISP', render: (r) => <span className="text-[12px]">{r.country || '—'} / {r.isp || '—'}</span> },
              { key: 'ts', header: 'Checked', render: (r) => <span className="text-[12px] text-[#9CA3AF]">{formatTimestamp(r.last_checked_at)}</span> },
            ]}
          />
        ) : (
          <EmptyState title="No External Lookups" message="Public IP reputation queries cached by SentinelX appear here." />
        )}
      </div>
    </div>
  )
}
