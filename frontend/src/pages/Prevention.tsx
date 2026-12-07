import React, { useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { ShieldBan, ShieldCheck } from 'lucide-react'
import { api, extractErrorMessage } from '../services/api'
import { useAuth } from '../context/AuthContext'
import { useToast } from '../components/common/ToastContext'
import { formatTimestamp } from '../utils/formatters'
import { PageHeader } from '../components/common/PageHeader'
import { ConfirmationModal } from '../components/common/ConfirmationModal'
import { EmptyState, ErrorBanner } from '../components/common/EmptyState'
import { StatusBadge } from '../components/common/SeverityBadge'
import { DataTable } from '../components/tables/DataTable'
import type { BlockedIPItem } from '../types'

export const Prevention: React.FC = () => {
  const { isAdmin } = useAuth()
  const { notify } = useToast()
  const queryClient = useQueryClient()
  const [ip, setIp] = useState('')
  const [reason, setReason] = useState('')
  const [duration, setDuration] = useState(60)
  const [modalOpen, setModalOpen] = useState(false)
  const [pendingUnblock, setPendingUnblock] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)

  const blocklistQ = useQuery({
    queryKey: ['prevention-blocklist'],
    queryFn: async () =>
      (
        await api.get<{
          ips_mode: string
          firewall_adapter: string
          protected_ips: string[]
          items: BlockedIPItem[]
        }>('/api/prevention/blocklist')
      ).data,
  })

  const historyQ = useQuery({
    queryKey: ['prevention-history'],
    queryFn: async () => (await api.get<{ items: BlockedIPItem[] }>('/api/prevention/history')).data,
  })

  const rulesQ = useQuery({
    queryKey: ['prevention-rules'],
    queryFn: async () =>
      (
        await api.get<{
          items: Array<{
            id: number
            rule_code: string
            name: string
            description: string
            threshold: number
            action: string
            is_enabled: boolean
          }>
        }>('/api/prevention/rules')
      ).data,
  })

  const confirmBlock = async () => {
    setModalOpen(false)
    setError(null)
    try {
      await api.post('/api/prevention/block', {
        ip_address: ip,
        reason,
        duration_minutes: duration,
        confirmed: true,
      })
      notify({ type: 'warning', title: 'IP Block Applied', message: `${ip} added to blocklist` })
      setIp('')
      setReason('')
      queryClient.invalidateQueries({ queryKey: ['prevention-blocklist'] })
      queryClient.invalidateQueries({ queryKey: ['prevention-history'] })
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to block IP'))
    }
  }

  const confirmUnblock = async () => {
    if (!pendingUnblock) return
    const target = pendingUnblock
    setPendingUnblock(null)
    setError(null)
    try {
      await api.post('/api/prevention/unblock', { ip_address: target, confirmed: true })
      notify({ type: 'success', title: 'IP Unblocked', message: target })
      queryClient.invalidateQueries({ queryKey: ['prevention-blocklist'] })
      queryClient.invalidateQueries({ queryKey: ['prevention-history'] })
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to unblock IP'))
    }
  }

  const info = blocklistQ.data
  const isSimulated = info?.firewall_adapter === 'simulated'

  return (
    <div className="space-y-5">
      <PageHeader
        title="Intrusion Prevention System (IPS)"
        subtitle="Safeguarded firewall rule management with loopback/management allowlist protection and mandatory confirmation"
        meta={
          info && (
            <div className="flex flex-wrap items-center gap-2 text-[11px]">
              <span className="px-2.5 py-1 rounded bg-[#15181E] border border-[#2F3543] text-[#2DD4BF] font-mono">
                Mode: {info.ips_mode}
              </span>
              <span className="px-2.5 py-1 rounded bg-[#15181E] border border-[#2F3543] text-[#ECEEF2] font-mono">
                Adapter: {info.firewall_adapter} {isSimulated ? '(Simulated)' : ''}
              </span>
            </div>
          )
        }
      />

      {info && (
        <div className="bg-[#111318] border border-[#232732] rounded-lg px-4 py-2.5 text-[12px] text-[#9CA3AF]">
          Protected Management Allowlist (never blocked):{' '}
          <span className="font-mono text-[#ECEEF2]">{info.protected_ips.join(', ')}</span>
          {info.ips_mode === 'DETECTION_ONLY' && (
            <span className="ml-2 text-[#FCD34D]">
              • Active blocking is currently disabled in DETECTION_ONLY mode (switch in Settings to MANUAL_PREVENTION to apply manual blocks).
            </span>
          )}
        </div>
      )}

      {error && <ErrorBanner message={error} onDismiss={() => setError(null)} />}

      {isAdmin && (
        <form
          onSubmit={(e) => {
            e.preventDefault()
            setModalOpen(true)
          }}
          className="soc-card p-4 space-y-3"
        >
          <div className="text-[13px] font-semibold text-[#ECEEF2]">Manual IP Block Action</div>
          <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
            <input
              type="text"
              required
              value={ip}
              onChange={(e) => setIp(e.target.value)}
              placeholder="Target IPv4/IPv6 (e.g., 203.0.113.50)"
              className="soc-input font-mono"
            />
            <input
              type="text"
              required
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              placeholder="Incident or threat justification"
              className="soc-input md:col-span-2"
            />
            <div className="flex gap-2">
              <input
                type="number"
                min={1}
                max={43200}
                value={duration}
                onChange={(e) => setDuration(Number(e.target.value))}
                className="soc-input w-24 font-mono"
                title="Duration in minutes"
              />
              <button type="submit" className="soc-btn-danger flex-1">
                <ShieldBan className="w-3.5 h-3.5" /> Block IP
              </button>
            </div>
          </div>
        </form>
      )}

      <div className="space-y-3">
        <h2 className="text-[15px] font-semibold text-[#ECEEF2]">Active Blocklist</h2>
        {info && info.items.length > 0 ? (
          <DataTable
            rows={info.items}
            rowKey={(r) => r.id}
            columns={[
              { key: 'ip', header: 'IP Address', render: (r) => <span className="font-mono text-[#FDA4AF]">{r.ip_address}</span> },
              { key: 'status', header: 'Status', render: (r) => <StatusBadge status={r.block_status} /> },
              { key: 'reason', header: 'Reason', render: (r) => <span className="text-[12px]">{r.reason}</span> },
              { key: 'mode', header: 'Origin / Adapter', render: (r) => <span className="text-[12px] text-[#9CA3AF]">{r.ips_mode} • {r.firewall_adapter}</span> },
              { key: 'exp', header: 'Expires', render: (r) => <span className="text-[12px] text-[#9CA3AF]">{formatTimestamp(r.expires_at)}</span> },
              {
                key: 'act',
                header: 'Action',
                render: (r) =>
                  isAdmin ? (
                    <button onClick={() => setPendingUnblock(r.ip_address)} className="soc-btn-secondary py-1 px-2.5 text-[11px]">
                      <ShieldCheck className="w-3.5 h-3.5 text-[#34D399]" /> Unblock
                    </button>
                  ) : (
                    <span className="text-[11px] text-[#6B7280]">Admin only</span>
                  ),
              },
            ]}
          />
        ) : (
          <EmptyState title="Blocklist Empty" message="No IP addresses are currently blocked by SentinelX IPS." />
        )}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="soc-card p-4 space-y-3">
          <h2 className="text-[14px] font-semibold text-[#ECEEF2]">Security Detection &amp; Prevention Rules</h2>
          <div className="space-y-2 text-[12px]">
            {(rulesQ.data?.items || []).map((rule) => (
              <div key={rule.id} className="p-3 rounded-md bg-[#111318] border border-[#232732] space-y-1">
                <div className="flex items-center justify-between">
                  <span className="font-mono text-[#2DD4BF] font-semibold">{rule.rule_code} — {rule.name}</span>
                  <StatusBadge status={rule.is_enabled ? 'AVAILABLE' : 'NOT_TRAINED'} />
                </div>
                <div className="text-[#9CA3AF]">{rule.description}</div>
              </div>
            ))}
          </div>
        </div>

        <div className="soc-card p-4 space-y-3">
          <h2 className="text-[14px] font-semibold text-[#ECEEF2]">Prevention Audit History</h2>
          {historyQ.data && historyQ.data.items.length > 0 ? (
            <div className="space-y-2 max-h-64 overflow-y-auto text-[12px]">
              {historyQ.data.items.map((h) => (
                <div key={h.id} className="flex flex-wrap justify-between px-3 py-2 rounded-md bg-[#111318] border border-[#232732]">
                  <span>
                    <strong className="font-mono text-[#ECEEF2]">{h.ip_address}</strong> — {h.reason}
                  </span>
                  <span className="text-[#9CA3AF]">{h.block_status} • {formatTimestamp(h.created_at)}</span>
                </div>
              ))}
            </div>
          ) : (
            <EmptyState title="No Prevention History" message="Applied and removed firewall actions appear here." />
          )}
        </div>
      </div>

      <ConfirmationModal
        open={modalOpen}
        title="Confirm Firewall Block Rule"
        description={`Apply a ${duration}-minute block for ${ip} using the '${info?.firewall_adapter || 'simulated'}' adapter? Reason: ${reason}`}
        confirmLabel="Apply Block Rule"
        danger
        onConfirm={confirmBlock}
        onCancel={() => setModalOpen(false)}
      />

      <ConfirmationModal
        open={pendingUnblock !== null}
        title="Confirm Unblock IP"
        description={`Remove active firewall block for ${pendingUnblock}?`}
        confirmLabel="Unblock IP"
        danger={false}
        onConfirm={confirmUnblock}
        onCancel={() => setPendingUnblock(null)}
      />
    </div>
  )
}
