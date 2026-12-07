import React, { useEffect, useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { Plus } from 'lucide-react'
import { api, extractErrorMessage } from '../services/api'
import { useAuth } from '../context/AuthContext'
import { useToast } from '../components/common/ToastContext'
import { formatTimestamp } from '../utils/formatters'
import { PageHeader } from '../components/common/PageHeader'
import { FilterDropdown } from '../components/common/Controls'
import { EmptyState, ErrorBanner } from '../components/common/EmptyState'
import { SeverityBadge, StatusBadge } from '../components/common/SeverityBadge'
import { IncidentTimeline, IncidentWorkflowStepper } from '../components/security/IncidentTimeline'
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
      await api.patch(`/api/incidents/${selectedId}`, { status })
      notify({ type: 'info', title: 'Incident Updated', message: `Status → ${status}` })
      queryClient.invalidateQueries({ queryKey: ['incidents-list'] })
      queryClient.invalidateQueries({ queryKey: ['incident-detail', selectedId] })
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed updating incident'))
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
                { label: 'OPEN', value: 'OPEN' },
                { label: 'INVESTIGATING', value: 'INVESTIGATING' },
                { label: 'CONTAINED', value: 'CONTAINED' },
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
                <div className="flex items-center gap-2">
                  <SeverityBadge severity={incDetail.severity} />
                  {isAnalystOrAdmin && incDetail.status !== 'CLOSED' && (
                    <select
                      value={incDetail.status}
                      onChange={(e) => updateStatus(e.target.value)}
                      className="soc-input py-1 text-[12px]"
                    >
                      <option value="OPEN">OPEN</option>
                      <option value="INVESTIGATING">INVESTIGATING</option>
                      <option value="CONTAINMENT_PENDING">CONTAINMENT_PENDING</option>
                      <option value="CONTAINED">CONTAINED</option>
                      <option value="RESOLVED">RESOLVED</option>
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
