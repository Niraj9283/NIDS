import React, { useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { AlertOctagon, CheckCircle2, RotateCcw, ShieldBan, ShieldCheck, XCircle } from 'lucide-react'
import { api, extractErrorMessage } from '../services/api'
import { useAuth } from '../context/AuthContext'
import { useToast } from '../components/common/ToastContext'
import { formatTimestamp } from '../utils/formatters'
import { PageHeader } from '../components/common/PageHeader'
import { ConfirmationModal } from '../components/common/ConfirmationModal'
import { EmptyState, ErrorBanner } from '../components/common/EmptyState'
import { SeverityBadge, StatusBadge } from '../components/common/SeverityBadge'
import { DataTable } from '../components/tables/DataTable'
import type { BlockedIPItem, PreventionHistoryEventItem, PreventionRequestItem } from '../types'

const PREVENTION_MODES = [
  'DETECTION_ONLY',
  'SIMULATION',
  'APPROVAL_REQUIRED',
  'POLICY_CONTROLLED_AUTOMATION',
] as const

export const Prevention: React.FC = () => {
  const { isSecurityAdmin: isAdmin, isAnalystOrAdmin } = useAuth()
  const { notify } = useToast()
  const queryClient = useQueryClient()
  const [ip, setIp] = useState('')
  const [reason, setReason] = useState('')
  const [duration, setDuration] = useState(60)
  const [severity, setSeverity] = useState<'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL'>('HIGH')
  const [modalOpen, setModalOpen] = useState(false)
  const [pendingUnblock, setPendingUnblock] = useState<string | null>(null)
  const [historyTab, setHistoryTab] = useState<'ALL' | 'FAILED' | 'SIMULATED'>('ALL')
  const [error, setError] = useState<string | null>(null)

  const invalidateAll = () => {
    queryClient.invalidateQueries({ queryKey: ['prevention-status'] })
    queryClient.invalidateQueries({ queryKey: ['prevention-blocklist'] })
    queryClient.invalidateQueries({ queryKey: ['prevention-requests'] })
    queryClient.invalidateQueries({ queryKey: ['prevention-history'] })
  }

  const statusQ = useQuery({
    queryKey: ['prevention-status'],
    queryFn: async () =>
      (
        await api.get<{
          ips_mode: string
          firewall_adapter: string
          adapter_available: boolean
          adapter_message: string
          is_simulated: boolean
          emergency_disabled: boolean
          emergency_reason?: string | null
          max_concurrent_blocks: number
          protected_ips: string[]
          active_blocks: number
          pending_approvals: number
        }>('/api/prevention/status')
      ).data,
  })

  const blocklistQ = useQuery({
    queryKey: ['prevention-blocklist'],
    queryFn: async () =>
      (
        await api.get<{
          ips_mode: string
          firewall_adapter: string
          emergency_disabled: boolean
          protected_ips: string[]
          items: BlockedIPItem[]
        }>('/api/prevention/blocklist')
      ).data,
  })

  const requestsQ = useQuery({
    queryKey: ['prevention-requests'],
    queryFn: async () =>
      (await api.get<{ items: PreventionRequestItem[] }>('/api/prevention/requests')).data,
  })

  const historyQ = useQuery({
    queryKey: ['prevention-history'],
    queryFn: async () =>
      (
        await api.get<{ items: BlockedIPItem[]; events: PreventionHistoryEventItem[] }>(
          '/api/prevention/history'
        )
      ).data,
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

  const switchMode = async (mode: string) => {
    setError(null)
    try {
      await api.post('/api/prevention/mode', { ips_mode: mode })
      notify({ type: 'info', title: 'Prevention Mode Updated', message: mode })
      invalidateAll()
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed updating prevention mode'))
    }
  }

  const toggleKillSwitch = async (disabled: boolean) => {
    setError(null)
    try {
      await api.post('/api/prevention/emergency-disable', {
        disabled,
        reason: disabled ? 'Emergency operator kill switch activated' : 'Kill switch cleared by admin',
        rollback_active_blocks: disabled,
      })
      notify({
        type: disabled ? 'warning' : 'success',
        title: disabled ? 'Emergency Kill Switch Active' : 'Prevention Re-enabled',
      })
      invalidateAll()
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed toggling emergency kill switch'))
    }
  }

  const createRecommendation = async () => {
    setError(null)
    try {
      await api.post('/api/prevention/requests', {
        target_ip: ip,
        threat_severity: severity,
        model_confidence: 0.9,
        proposed_action: 'BLOCK_IP',
        reason,
        duration_minutes: duration,
      })
      notify({ type: 'info', title: 'Prevention Recommendation Created', message: `${ip} queued for approval` })
      setIp('')
      setReason('')
      invalidateAll()
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed creating prevention recommendation'))
    }
  }

  const approveRequest = async (id: number) => {
    setError(null)
    try {
      const res = await api.post<PreventionRequestItem>(`/api/prevention/requests/${id}/approve`, {
        confirmed: true,
      })
      notify({
        type: 'warning',
        title: `Request #${id} ${res.data.status}`,
        message: `${res.data.target_ip} (${res.data.verified ? 'Verified' : 'Recorded'})`,
      })
      invalidateAll()
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed approving prevention request'))
      invalidateAll()
    }
  }

  const rejectRequest = async (id: number) => {
    setError(null)
    try {
      await api.post(`/api/prevention/requests/${id}/reject`, {
        reason: 'Rejected by Security Administrator after evidence review',
      })
      notify({ type: 'info', title: `Request #${id} Rejected` })
      invalidateAll()
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed rejecting request'))
    }
  }

  const rollbackRequest = async (id: number) => {
    setError(null)
    try {
      await api.post(`/api/prevention/requests/${id}/rollback`)
      notify({ type: 'success', title: `Request #${id} Rolled Back` })
      invalidateAll()
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed rolling back request'))
    }
  }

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
      invalidateAll()
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to block IP'))
      invalidateAll()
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
      invalidateAll()
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to unblock IP'))
    }
  }

  const statusInfo = statusQ.data
  const info = blocklistQ.data
  const requests = requestsQ.data?.items || []
  const pendingApprovals = requests.filter((r) => r.status === 'PENDING_APPROVAL')
  const executedRequests = requests.filter((r) => ['EXECUTED', 'VERIFIED', 'SIMULATED'].includes(r.status))
  const expiringBlocks = (info?.items || []).filter((b) => b.expiring_soon)
  const events = historyQ.data?.events || []
  const filteredEvents = events.filter((e) => {
    if (historyTab === 'FAILED') return e.outcome === 'FAILED'
    if (historyTab === 'SIMULATED') return e.simulated || e.outcome === 'SIMULATED'
    return true
  })

  return (
    <div className="space-y-5">
      <PageHeader
        title="Prevention Management"
        subtitle="Controlled, auditable, and reversible firewall prevention with approval workflow, expiration, and kill switch"
        meta={
          statusInfo && (
            <div className="flex flex-wrap items-center gap-2 text-[11px]">
              <span className="px-2.5 py-1 rounded bg-[#15181E] border border-[#2F3543] text-[#2DD4BF] font-mono">
                Mode: {statusInfo.ips_mode}
              </span>
              <span className="px-2.5 py-1 rounded bg-[#15181E] border border-[#2F3543] text-[#ECEEF2] font-mono">
                Adapter: {statusInfo.firewall_adapter} {statusInfo.is_simulated ? '(Simulated)' : ''}
              </span>
              <span className="px-2.5 py-1 rounded bg-[#15181E] border border-[#2F3543] text-[#FCD34D] font-mono">
                Pending: {pendingApprovals.length} • Active: {statusInfo.active_blocks}/{statusInfo.max_concurrent_blocks}
              </span>
            </div>
          )
        }
        actions={
          isAdmin && statusInfo && (
            <div className="flex flex-wrap items-center gap-2">
              <select
                value={statusInfo.ips_mode}
                onChange={(e) => switchMode(e.target.value)}
                className="soc-input py-1.5 text-[12px] font-mono"
                aria-label="Prevention Mode"
              >
                {PREVENTION_MODES.map((m) => (
                  <option key={m} value={m}>
                    {m}
                  </option>
                ))}
              </select>
              <button
                type="button"
                onClick={() => toggleKillSwitch(!statusInfo.emergency_disabled)}
                className={statusInfo.emergency_disabled ? 'soc-btn-primary' : 'soc-btn-danger'}
              >
                <AlertOctagon className="w-3.5 h-3.5" />
                {statusInfo.emergency_disabled ? 'Clear Kill Switch' : 'Emergency Disable'}
              </button>
            </div>
          )
        }
      />

      {statusInfo?.emergency_disabled && (
        <div className="bg-rose-950/50 border border-rose-500/40 rounded-lg px-4 py-2.5 text-[12px] text-rose-200">
          <strong>EMERGENCY KILL SWITCH ACTIVE:</strong> All active blocking is halted ({statusInfo.emergency_reason}).
        </div>
      )}

      {info && (
        <div className="bg-[#111318] border border-[#232732] rounded-lg px-4 py-2.5 text-[12px] text-[#9CA3AF]">
          Protected Management Allowlist (never blocked):{' '}
          <span className="font-mono text-[#ECEEF2]">{info.protected_ips.join(', ')}</span>
          {info.ips_mode === 'DETECTION_ONLY' && (
            <span className="ml-2 text-[#FCD34D]">
              • Active blocking is disabled in DETECTION_ONLY mode. Switch to SIMULATION or APPROVAL_REQUIRED to test or approve blocks.
            </span>
          )}
        </div>
      )}

      {error && <ErrorBanner message={error} onDismiss={() => setError(null)} />}

      {isAnalystOrAdmin && (
        <form
          onSubmit={(e) => {
            e.preventDefault()
            setModalOpen(true)
          }}
          className="soc-card p-4 space-y-3"
        >
          <div className="text-[13px] font-semibold text-[#ECEEF2]">
            Recommend or Apply Controlled IP Block
          </div>
          <div className="grid grid-cols-1 md:grid-cols-5 gap-3">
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
            <select
              value={severity}
              onChange={(e) => setSeverity(e.target.value as 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL')}
              className="soc-input"
            >
              <option value="LOW">LOW</option>
              <option value="MEDIUM">MEDIUM</option>
              <option value="HIGH">HIGH</option>
              <option value="CRITICAL">CRITICAL</option>
            </select>
            <input
              type="number"
              min={1}
              max={43200}
              value={duration}
              onChange={(e) => setDuration(Number(e.target.value))}
              className="soc-input font-mono"
              title="Duration in minutes"
            />
          </div>
          <div className="flex flex-wrap justify-end gap-2">
            <button
              type="button"
              onClick={createRecommendation}
              disabled={!ip.trim() || !reason.trim()}
              className="soc-btn-secondary"
            >
              Submit for Approval
            </button>
            {isAdmin && (
              <button type="submit" className="soc-btn-danger">
                <ShieldBan className="w-3.5 h-3.5" /> Apply Confirmed Block
              </button>
            )}
          </div>
        </form>
      )}

      {/* Pending Approvals */}
      <div className="space-y-3">
        <h2 className="text-[15px] font-semibold text-[#ECEEF2]">
          Pending Approvals ({pendingApprovals.length})
        </h2>
        {pendingApprovals.length > 0 ? (
          <DataTable
            rows={pendingApprovals}
            rowKey={(r) => r.id}
            columns={[
              { key: 'ip', header: 'Target IP', render: (r) => <span className="font-mono text-[#FDA4AF]">{r.target_ip}</span> },
              { key: 'sev', header: 'Severity', render: (r) => <SeverityBadge severity={r.threat_severity} /> },
              { key: 'conf', header: 'Confidence', render: (r) => <span className="font-mono text-[12px]">{(r.model_confidence * 100).toFixed(0)}%</span> },
              { key: 'reason', header: 'Reason', render: (r) => <span className="text-[12px]">{r.reason}</span> },
              { key: 'dur', header: 'Duration', render: (r) => <span className="font-mono text-[12px]">{r.duration_minutes}m</span> },
              {
                key: 'act',
                header: 'Approval',
                render: (r) =>
                  isAdmin ? (
                    <div className="flex items-center gap-1.5">
                      <button type="button" onClick={() => approveRequest(r.id)} className="soc-btn-secondary py-1 px-2 text-[11px]">
                        <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" /> Approve
                      </button>
                      <button type="button" onClick={() => rejectRequest(r.id)} className="soc-btn-secondary py-1 px-2 text-[11px]">
                        <XCircle className="w-3.5 h-3.5 text-rose-400" /> Reject
                      </button>
                    </div>
                  ) : (
                    <span className="text-[11px] text-[#6B7280]">Security Admin only</span>
                  ),
              },
            ]}
          />
        ) : (
          <EmptyState title="No Pending Approvals" message="Suspicious host block recommendations awaiting admin review appear here." />
        )}
      </div>

      {/* Active & Expiring Blocks */}
      <div className="space-y-3">
        <div className="flex items-center justify-between">
          <h2 className="text-[15px] font-semibold text-[#ECEEF2]">
            Active Blocks ({info?.items.length || 0})
            {expiringBlocks.length > 0 && (
              <span className="ml-2 text-[12px] font-normal text-[#FCD34D]">
                • {expiringBlocks.length} expiring within 15m
              </span>
            )}
          </h2>
        </div>
        {info && info.items.length > 0 ? (
          <DataTable
            rows={info.items}
            rowKey={(r) => r.id}
            columns={[
              { key: 'ip', header: 'IP Address', render: (r) => <span className="font-mono text-[#FDA4AF]">{r.ip_address}</span> },
              { key: 'status', header: 'Status', render: (r) => <StatusBadge status={r.expiring_soon ? 'EXPIRING_SOON' : r.block_status} /> },
              { key: 'reason', header: 'Reason', render: (r) => <span className="text-[12px]">{r.reason}</span> },
              { key: 'mode', header: 'Mode / Adapter', render: (r) => <span className="text-[12px] text-[#9CA3AF]">{r.ips_mode} • {r.firewall_adapter}</span> },
              { key: 'exp', header: 'Expires', render: (r) => <span className="text-[12px] text-[#9CA3AF]">{formatTimestamp(r.expires_at)}</span> },
              {
                key: 'act',
                header: 'Rollback',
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
          <EmptyState title="Blocklist Empty" message="No IP addresses are currently actively blocked by SentinelX IPS." />
        )}
      </div>

      {/* Rollback Controls for Executed/Simulated Requests */}
      {executedRequests.length > 0 && (
        <div className="soc-card p-4 space-y-3">
          <h2 className="text-[14px] font-semibold text-[#ECEEF2]">Reversible Executed / Simulated Requests</h2>
          <div className="space-y-2 text-[12px]">
            {executedRequests.map((req) => (
              <div key={req.id} className="flex flex-wrap items-center justify-between gap-2 px-3 py-2 rounded-md bg-[#111318] border border-[#232732]">
                <div>
                  <span className="font-mono text-[#ECEEF2] font-semibold">{req.target_ip}</span>{' '}
                  <span className="text-[#9CA3AF]">• {req.status} {req.verified ? '(Verified)' : ''} • {req.reason}</span>
                </div>
                {isAdmin && (
                  <button type="button" onClick={() => rollbackRequest(req.id)} className="soc-btn-secondary py-1 px-2.5 text-[11px]">
                    <RotateCcw className="w-3.5 h-3.5 text-[#2DD4BF]" /> Rollback
                  </button>
                )}
              </div>
            ))}
          </div>
        </div>
      )}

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
          <div className="flex items-center justify-between gap-2">
            <h2 className="text-[14px] font-semibold text-[#ECEEF2]">Prevention Audit, Simulation &amp; Failure History</h2>
            <div className="flex gap-1 text-[11px]">
              {(['ALL', 'SIMULATED', 'FAILED'] as const).map((tab) => (
                <button
                  key={tab}
                  type="button"
                  onClick={() => setHistoryTab(tab)}
                  className={`px-2 py-0.5 rounded font-mono ${historyTab === tab ? 'bg-[#5E6AD2] text-white' : 'bg-[#15181E] text-[#9CA3AF]'}`}
                >
                  {tab}
                </button>
              ))}
            </div>
          </div>
          {filteredEvents.length > 0 ? (
            <div className="space-y-2 max-h-64 overflow-y-auto text-[12px]">
              {filteredEvents.map((e) => (
                <div key={e.id} className="flex flex-wrap justify-between px-3 py-2 rounded-md bg-[#111318] border border-[#232732]">
                  <span>
                    <strong className="font-mono text-[#ECEEF2]">{e.ip_address}</strong> [{e.action}] — {e.reason}
                  </span>
                  <span className="text-[#9CA3AF]">
                    {e.outcome} {e.simulated ? '(SIM)' : ''} • {formatTimestamp(e.created_at)}
                  </span>
                </div>
              ))}
            </div>
          ) : (
            <EmptyState title="No Matching Events" message="Applied, simulated, rolled-back, expired, and failed actions appear here." />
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
