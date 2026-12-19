import React, { useEffect, useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { Database, Download, Plus, ShieldCheck } from 'lucide-react'
import { api, extractErrorMessage } from '../services/api'
import { useAuth } from '../context/AuthContext'
import { useToast } from '../components/common/ToastContext'
import { formatTimestamp } from '../utils/formatters'
import { PageHeader } from '../components/common/PageHeader'
import { FilterDropdown } from '../components/common/Controls'
import { EmptyState, ErrorBanner } from '../components/common/EmptyState'
import { SeverityBadge, StatusBadge } from '../components/common/SeverityBadge'
import { IncidentTimeline, IncidentWorkflowStepper } from '../components/security/IncidentTimeline'
import { ShapExplanationPanel } from '../components/security/ShapExplanationPanel'
import type { IncidentItem } from '../types'

export const IncidentManagement: React.FC = () => {
  const { isAnalystOrAdmin } = useAuth()
  const { notify } = useToast()
  const queryClient = useQueryClient()

  const [statusFilter, setStatusFilter] = useState('')
  const [selectedId, setSelectedId] = useState<number | null>(null)
  const [noteText, setNoteText] = useState('')
  const [closeSummary, setCloseSummary] = useState('')
  const [showCreate, setShowCreate] = useState(false)
  const [newTitle, setNewTitle] = useState('')
  const [newIp, setNewIp] = useState('')
  const [newSev, setNewSev] = useState('HIGH')
  const [newSummary, setNewSummary] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [verifyResults, setVerifyResults] = useState<Record<number, { valid: boolean; reason?: string }>>({})

  const listQ = useQuery({
    queryKey: ['incidents-list', statusFilter],
    queryFn: async () => {
      const params = new URLSearchParams({ page: '1', page_size: '40' })
      if (statusFilter) params.set('status', statusFilter)
      return (await api.get<{ items: IncidentItem[] }>(`/api/incidents?${params}`)).data
    },
  })

  useEffect(() => {
    if (selectedId === null && listQ.data && listQ.data.items.length > 0) {
      setSelectedId(listQ.data.items[0].id)
    }
  }, [listQ.data, selectedId])

  const detailQ = useQuery({
    queryKey: ['incident-detail', selectedId],
    enabled: selectedId !== null,
    queryFn: async () => (await api.get<IncidentItem>(`/api/incidents/${selectedId}`)).data,
  })

  const createIncident = async (e: React.FormEvent) => {
    e.preventDefault()
    setError(null)
    try {
      const res = await api.post<IncidentItem>('/api/incidents', {
        title: newTitle,
        summary: newSummary,
        severity: newSev,
        primary_source_ip: newIp,
      })
      setShowCreate(false)
      setNewTitle('')
      setNewIp('')
      setNewSummary('')
      setSelectedId(res.data.id)
      notify({ type: 'success', title: 'Incident Created', message: res.data.incident_code })
      queryClient.invalidateQueries({ queryKey: ['incidents-list'] })
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed creating incident'))
    }
  }

  const updateStatus = async (status: string) => {
    if (!selectedId) return
    setError(null)
    try {
      await api.patch(`/api/incidents/${selectedId}`, {
        status,
        version: incDetail?.version,
      })
      notify({ type: 'info', title: 'Incident Updated', message: `Status → ${status}` })
      queryClient.invalidateQueries({ queryKey: ['incidents-list'] })
      queryClient.invalidateQueries({ queryKey: ['incident-detail', selectedId] })
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed updating incident'))
    }
  }

  const collectEvidence = async () => {
    if (!selectedId) return
    setError(null)
    try {
      const res = await api.post<{ collected_count: number }>(`/api/incidents/${selectedId}/evidence/collect`)
      notify({ type: 'success', title: 'Evidence Collected', message: `${res.data.collected_count} item(s) hashed & vaulted` })
      queryClient.invalidateQueries({ queryKey: ['incident-detail', selectedId] })
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed collecting evidence'))
    }
  }

  const verifyEvidence = async (evidenceId: number) => {
    if (!selectedId) return
    setError(null)
    try {
      const res = await api.get<{ valid: boolean; reason?: string }>(`/api/incidents/${selectedId}/evidence/${evidenceId}/verify`)
      setVerifyResults((prev) => ({ ...prev, [evidenceId]: res.data }))
      notify({
        type: res.data.valid ? 'success' : 'error',
        title: res.data.valid ? 'SHA-256 Verified' : 'Integrity Mismatch',
        message: res.data.valid ? `Evidence #${evidenceId} matches stored SHA-256` : res.data.reason || 'Hash mismatch',
      })
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed verifying evidence'))
    }
  }

  const exportReport = async (format: 'pdf' | 'json') => {
    if (!selectedId) return
    setError(null)
    try {
      const res = await api.get(`/api/incidents/${selectedId}/export?format=${format}`, {
        responseType: 'blob',
      })
      const blob = new Blob([res.data], { type: format === 'pdf' ? 'application/pdf' : 'application/json' })
      const url = window.URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = `sentinelx_incident_${selectedId}.${format}`
      a.click()
      window.URL.revokeObjectURL(url)
      notify({ type: 'success', title: `Exported ${format.toUpperCase()} Report` })
    } catch (err) {
      setError(extractErrorMessage(err, `Failed exporting ${format.toUpperCase()} report`))
    }
  }

  const submitNote = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!selectedId || !noteText.trim()) return
    setError(null)
    try {
      await api.post(`/api/incidents/${selectedId}/notes`, { note: noteText })
      setNoteText('')
      notify({ type: 'success', title: 'Note Added' })
      queryClient.invalidateQueries({ queryKey: ['incident-detail', selectedId] })
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed adding note'))
    }
  }

  const handleClose = async () => {
    if (!selectedId || !closeSummary.trim()) return
    setError(null)
    try {
      await api.post(`/api/incidents/${selectedId}/close`, { resolution_summary: closeSummary })
      setCloseSummary('')
      notify({ type: 'success', title: 'Incident Closed' })
      queryClient.invalidateQueries({ queryKey: ['incidents-list'] })
      queryClient.invalidateQueries({ queryKey: ['incident-detail', selectedId] })
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed closing incident'))
    }
  }

  const incDetail = detailQ.data

  return (
    <div className="space-y-5">
      <PageHeader
        title="Incident Management"
        subtitle="Correlated security incidents, analyst investigation notes, workflow progression, and closure"
        actions={
          <div className="flex items-center gap-2">
            <FilterDropdown
              value={statusFilter}
              onChange={setStatusFilter}
              options={[
                { label: 'All Statuses', value: '' },
                { label: 'NEW', value: 'NEW' },
                { label: 'OPEN', value: 'OPEN' },
                { label: 'TRIAGED', value: 'TRIAGED' },
                { label: 'INVESTIGATING', value: 'INVESTIGATING' },
                { label: 'CONTAINMENT_PENDING', value: 'CONTAINMENT_PENDING' },
                { label: 'CONTAINED', value: 'CONTAINED' },
                { label: 'RESOLVED', value: 'RESOLVED' },
                { label: 'FALSE_POSITIVE', value: 'FALSE_POSITIVE' },
                { label: 'CLOSED', value: 'CLOSED' },
              ]}
            />
            {isAnalystOrAdmin && (
              <button onClick={() => setShowCreate((v) => !v)} className="soc-btn-primary">
                <Plus className="w-3.5 h-3.5" /> New Incident
              </button>
            )}
          </div>
        }
      />

      {error && <ErrorBanner message={error} onDismiss={() => setError(null)} />}

      {showCreate && (
        <form onSubmit={createIncident} className="soc-card p-4 space-y-3">
          <div className="text-[13px] font-semibold text-[#ECEEF2]">Create Security Incident</div>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
            <input required value={newTitle} onChange={(e) => setNewTitle(e.target.value)} placeholder="Incident title" className="soc-input" />
            <input required value={newIp} onChange={(e) => setNewIp(e.target.value)} placeholder="Primary source IP" className="soc-input font-mono" />
            <select value={newSev} onChange={(e) => setNewSev(e.target.value)} className="soc-input">
              <option value="LOW">LOW</option>
              <option value="MEDIUM">MEDIUM</option>
              <option value="HIGH">HIGH</option>
              <option value="CRITICAL">CRITICAL</option>
            </select>
          </div>
          <textarea required rows={2} value={newSummary} onChange={(e) => setNewSummary(e.target.value)} placeholder="Investigation summary..." className="soc-input w-full" />
          <div className="flex justify-end gap-2">
            <button type="button" onClick={() => setShowCreate(false)} className="soc-btn-secondary">Cancel</button>
            <button type="submit" className="soc-btn-primary">Create Incident</button>
          </div>
        </form>
      )}

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
        {/* Left: Incident Queue */}
        <div className="xl:col-span-4 soc-card divide-y divide-[#232732] max-h-[700px] overflow-y-auto">
          {(listQ.data?.items || []).length === 0 ? (
            <div className="p-6">
              <EmptyState title="No Incidents" message="Correlated alerts or manually escalated events create incidents here." />
            </div>
          ) : (
            (listQ.data?.items || []).map((inc) => (
              <button
                key={inc.id}
                onClick={() => setSelectedId(inc.id)}
                className={`w-full text-left p-3.5 transition-colors space-y-1.5 ${
                  selectedId === inc.id ? 'bg-[#1C2028] border-l-2 border-l-[#5E6AD2]' : 'hover:bg-[#111318]'
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-[11px] font-semibold text-[#2DD4BF]">{inc.incident_code}</span>
                  <SeverityBadge severity={inc.severity} />
                </div>
                <div className="text-[13px] font-medium text-[#ECEEF2] truncate">{inc.title}</div>
                <div className="flex items-center justify-between text-[11px] text-[#6B7280]">
                  <StatusBadge status={inc.status} />
                  <span className="font-mono">{inc.alert_count} alerts • Risk {inc.max_risk_score}</span>
                </div>
              </button>
            ))
          )}
        </div>

        {/* Right: Detail Workspace */}
        <div className="xl:col-span-8 soc-card p-5 space-y-5">
          {incDetail ? (
            <>
              <div className="flex flex-wrap items-start justify-between gap-3 pb-4 border-b border-[#232732]">
                <div>
                  <div className="text-[11px] font-mono text-[#2DD4BF]">
                    {incDetail.incident_code} • Source {incDetail.primary_source_ip}
                  </div>
                  <h2 className="text-[18px] font-semibold text-[#ECEEF2] mt-0.5">{incDetail.title}</h2>
                  <div className="text-[11px] text-[#6B7280] mt-0.5">
                    Created {formatTimestamp(incDetail.created_at)}
                  </div>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <SeverityBadge severity={incDetail.severity} />
                  {isAnalystOrAdmin && (
                    <>
                      <button
                        type="button"
                        onClick={() => exportReport('pdf')}
                        className="soc-btn-secondary py-1 text-[11px]"
                        title="Export Incident PDF Report"
                      >
                        <Download className="w-3.5 h-3.5" /> PDF
                      </button>
                      <button
                        type="button"
                        onClick={() => exportReport('json')}
                        className="soc-btn-secondary py-1 text-[11px]"
                        title="Export Incident JSON Report"
                      >
                        <Download className="w-3.5 h-3.5" /> JSON
                      </button>
                    </>
                  )}
                  {isAnalystOrAdmin && incDetail.status !== 'CLOSED' && (
                    <select
                      value={incDetail.status}
                      onChange={(e) => updateStatus(e.target.value)}
                      className="soc-input py-1 text-[12px]"
                    >
                      <option value="NEW">NEW</option>
                      <option value="OPEN">OPEN</option>
                      <option value="TRIAGED">TRIAGED</option>
                      <option value="INVESTIGATING">INVESTIGATING</option>
                      <option value="CONTAINMENT_PENDING">CONTAINMENT_PENDING</option>
                      <option value="CONTAINED">CONTAINED</option>
                      <option value="RESOLVED">RESOLVED</option>
                      <option value="FALSE_POSITIVE">FALSE_POSITIVE</option>
                    </select>
                  )}
                </div>
              </div>

              <IncidentWorkflowStepper currentStatus={incDetail.status} />

              <p className="text-[13px] text-[#9CA3AF] leading-relaxed">{incDetail.summary}</p>

              {/* Related Alerts */}
              {incDetail.alerts && incDetail.alerts.length > 0 && (
                <div>
                  <div className="text-[11px] uppercase tracking-wider text-[#6B7280] font-semibold mb-2">
                    Correlated Alerts ({incDetail.alerts.length})
                  </div>
                  <div className="space-y-1.5 max-h-40 overflow-y-auto">
                    {incDetail.alerts.map((a) => (
                      <div key={a.id} className="flex items-center justify-between px-3 py-2 rounded-md bg-[#111318] border border-[#232732] text-[12px]">
                        <span className="text-[#ECEEF2] truncate mr-2">{a.title}</span>
                        <span className="font-mono text-[#9CA3AF] shrink-0">Risk {a.risk_score}</span>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* Detection Evidence & SHAP */}
              <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
                <div className="p-3 rounded-md bg-[#111318] border border-[#232732] space-y-2">
                  <div className="text-[11px] uppercase tracking-wider text-[#6B7280] font-semibold">
                    Detection Evidence ({(incDetail.detection_evidence || []).length})
                  </div>
                  {(incDetail.detection_evidence || []).length > 0 ? (
                    <div className="space-y-1.5 max-h-40 overflow-y-auto text-[11px] font-mono">
                      {incDetail.detection_evidence!.map((ev) => (
                        <div key={ev.id} className="flex justify-between bg-[#0B0C0F] px-2.5 py-1.5 rounded">
                          <span>{ev.source_ip} → {ev.destination_ip}:{ev.destination_port} ({ev.attack_category})</span>
                          <span className="text-[#FDA4AF]">Risk {ev.risk_score}</span>
                        </div>
                      ))}
                    </div>
                  ) : (
                    <p className="text-[12px] text-[#6B7280]">No linked detection logs.</p>
                  )}
                </div>

                <div className="p-3 rounded-md bg-[#111318] border border-[#232732] space-y-2">
                  <div className="text-[11px] uppercase tracking-wider text-[#6B7280] font-semibold">
                    SHAP Explanation
                  </div>
                  <ShapExplanationPanel explanation={incDetail.shap_explanation || undefined} />
                </div>
              </div>

              {/* MITRE ATT&CK, IP Reputation, Behavioural & Campaigns */}
              <div className="grid grid-cols-1 xl:grid-cols-2 gap-4 text-[12px]">
                <div className="p-3 rounded-md bg-[#111318] border border-[#232732] space-y-2">
                  <div className="text-[11px] uppercase tracking-wider text-[#6B7280] font-semibold">
                    MITRE ATT&amp;CK Mapping ({(incDetail.mitre_mappings || []).length})
                  </div>
                  {(incDetail.mitre_mappings || []).length > 0 ? (
                    <div className="space-y-1.5">
                      {incDetail.mitre_mappings!.map((m) => (
                        <div key={m.technique_id} className="bg-[#0B0C0F] px-2.5 py-1.5 rounded">
                          <div className="flex justify-between font-mono text-[11px]">
                            <span className="text-[#7C86E8] font-semibold">{m.technique_id} — {m.technique_name}</span>
                            <span className="text-[#FCD34D]">{m.evidence_type}</span>
                          </div>
                          <div className="text-[11px] text-[#9CA3AF] mt-0.5">{m.reason}</div>
                        </div>
                      ))}
                    </div>
                  ) : (
                    <p className="text-[#6B7280]">No MITRE techniques mapped.</p>
                  )}
                </div>

                <div className="p-3 rounded-md bg-[#111318] border border-[#232732] space-y-2">
                  <div className="flex items-center justify-between">
                    <span className="text-[11px] uppercase tracking-wider text-[#6B7280] font-semibold">
                      IP Reputation &amp; Related Flows
                    </span>
                    {isAnalystOrAdmin && (
                      <button
                        type="button"
                        onClick={async () => {
                          try {
                            await api.post(`/api/incidents/${incDetail.id}/enrich`)
                            notify({ type: 'info', title: 'Incident Enriched' })
                            queryClient.invalidateQueries({ queryKey: ['incident-detail', incDetail.id] })
                          } catch (err) {
                            setError(extractErrorMessage(err, 'Enrichment failed'))
                          }
                        }}
                        className="text-[11px] text-[#2DD4BF] hover:underline"
                      >
                        Enrich Public IPs
                      </button>
                    )}
                  </div>
                  {(incDetail.ip_reputation || []).map((rep) => (
                    <div key={rep.ip_address} className="flex justify-between bg-[#0B0C0F] px-2.5 py-1.5 rounded font-mono text-[11px]">
                      <span>{rep.ip_address} ({rep.scope})</span>
                      <span className={rep.is_malicious ? 'text-[#FDA4AF]' : 'text-[#9CA3AF]'}>
                        {rep.provider}{rep.reputation_score != null ? ` (${rep.reputation_score})` : ''}
                      </span>
                    </div>
                  ))}
                  {incDetail.behavioural_anomalies && incDetail.behavioural_anomalies.deviation_flags.length > 0 && (
                    <div className="text-[11px] text-[#FCD34D]">
                      Behaviour: {incDetail.behavioural_anomalies.deviation_flags.join('; ')}
                    </div>
                  )}
                  {(incDetail.related_campaigns || []).length > 0 && (
                    <div className="text-[11px] text-[#7C86E8]">
                      Campaigns: {incDetail.related_campaigns!.map((c) => c.title).join(', ')}
                    </div>
                  )}
                  {(incDetail.related_flows || []).length > 0 && (
                    <div className="text-[11px] text-[#9CA3AF]">
                      Related flows recorded: {incDetail.related_flows!.length}
                    </div>
                  )}
                </div>
              </div>

              {/* Digital Evidence Vault */}
              <div className="space-y-2.5 p-3.5 rounded-md bg-[#111318] border border-[#232732]">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2 text-[11px] uppercase tracking-wider text-[#6B7280] font-semibold">
                    <Database className="w-3.5 h-3.5 text-[#2DD4BF]" />
                    Digital Evidence Vault ({(incDetail.evidence || []).length})
                  </div>
                  {isAnalystOrAdmin && (
                    <button type="button" onClick={collectEvidence} className="soc-btn-secondary py-1 text-[11px]">
                      Collect &amp; Hash Evidence
                    </button>
                  )}
                </div>
                {(incDetail.evidence || []).length === 0 ? (
                  <p className="text-[12px] text-[#6B7280]">No evidence snapshots vaulted yet. Click &ldquo;Collect &amp; Hash Evidence&rdquo; to freeze current artifacts.</p>
                ) : (
                  <div className="space-y-1.5">
                    {(incDetail.evidence || []).map((ev) => {
                      const vr = verifyResults[ev.id]
                      return (
                        <div key={ev.id} className="flex flex-wrap items-center justify-between gap-2 bg-[#0B0C0F] px-3 py-2 rounded border border-[#232732] text-[11px]">
                          <div className="space-y-0.5 min-w-0">
                            <div className="font-semibold text-[#ECEEF2]">{ev.evidence_type} <span className="text-[#6B7280] font-mono">({ev.title})</span></div>
                            <div className="font-mono text-[#2DD4BF] truncate">SHA-256: {ev.sha256_hash}</div>
                            <div className="text-[#6B7280]">By {ev.collected_by_username} • {formatTimestamp(ev.created_at)}</div>
                          </div>
                          <div className="flex items-center gap-2">
                            {vr && (
                              <span className={`px-2 py-0.5 rounded font-mono text-[10px] ${vr.valid ? 'bg-emerald-500/20 text-emerald-300' : 'bg-rose-500/20 text-rose-300'}`}>
                                {vr.valid ? 'HASH VALID' : 'TAMPERED'}
                              </span>
                            )}
                            {isAnalystOrAdmin && (
                              <button type="button" onClick={() => verifyEvidence(ev.id)} className="soc-btn-secondary py-1 text-[11px]">
                                <ShieldCheck className="w-3.5 h-3.5" /> Verify
                              </button>
                            )}
                          </div>
                        </div>
                      )
                    })}
                  </div>
                )}
              </div>

              {/* Notes */}
              <div className="space-y-2.5">
                <div className="text-[11px] uppercase tracking-wider text-[#6B7280] font-semibold">
                  Analyst Investigation Notes
                </div>
                {isAnalystOrAdmin && (
                  <form onSubmit={submitNote} className="flex gap-2">
                    <input
                      value={noteText}
                      onChange={(e) => setNoteText(e.target.value)}
                      placeholder="Record observation, triage note, or containment step..."
                      className="soc-input flex-1"
                    />
                    <button type="submit" className="soc-btn-primary">Add Note</button>
                  </form>
                )}
                {(incDetail.notes || []).length === 0 ? (
                  <p className="text-[12px] text-[#6B7280]">No analyst notes recorded yet.</p>
                ) : (
                  <div className="space-y-2">
                    {incDetail.notes?.map((n) => (
                      <div key={n.id} className="p-3 rounded-md bg-[#111318] border border-[#232732] text-[12px]">
                        <div className="flex justify-between text-[11px] text-[#6B7280] mb-1">
                          <span className="text-[#2DD4BF] font-mono">@{n.author_username}</span>
                          <span>{formatTimestamp(n.created_at)}</span>
                        </div>
                        <div className="text-[#ECEEF2]">{n.note}</div>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {/* Timeline */}
              <div>
                <div className="text-[11px] uppercase tracking-wider text-[#6B7280] font-semibold mb-2.5">
                  Incident Timeline
                </div>
                <IncidentTimeline events={incDetail.timeline || []} />
              </div>

              {isAnalystOrAdmin && incDetail.status !== 'CLOSED' && (
                <div className="flex flex-wrap gap-2 pt-3 border-t border-[#232732]">
                  <input
                    value={closeSummary}
                    onChange={(e) => setCloseSummary(e.target.value)}
                    placeholder="Enter final resolution summary to close incident..."
                    className="soc-input flex-1 min-w-[220px]"
                  />
                  <button onClick={handleClose} className="soc-btn-primary">
                    Close Incident
                  </button>
                </div>
              )}
            </>
          ) : (
            <EmptyState title="Select an Incident" message="Choose an incident from the queue to inspect its timeline, correlated alerts, and notes." />
          )}
        </div>
      </div>
    </div>
  )
}
