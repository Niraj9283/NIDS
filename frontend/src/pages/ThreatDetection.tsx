import React, { useEffect, useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { Search, SlidersHorizontal, Upload } from 'lucide-react'
import { api, extractErrorMessage } from '../services/api'
import { useAuth } from '../context/AuthContext'
import { useToast } from '../components/common/ToastContext'
import { formatTimestamp } from '../utils/formatters'
import { PageHeader } from '../components/common/PageHeader'
import { FilterDropdown, SearchBar } from '../components/common/Controls'
import { EmptyState, ErrorBanner } from '../components/common/EmptyState'
import { PredictionBadge, SeverityBadge } from '../components/common/SeverityBadge'
import { ShapExplanationPanel } from '../components/security/ShapExplanationPanel'
import type { DetectionRecord } from '../types'

const MODEL_ORDER = ['xgboost', 'ft_transformer', 'lstm', 'autoencoder', 'isolation_forest']

export const ThreatDetection: React.FC = () => {
  const { isAnalystOrAdmin } = useAuth()
  const { notify } = useToast()
  const queryClient = useQueryClient()

  const [search, setSearch] = useState('')
  const [severityFilter, setSeverityFilter] = useState('')
  const [selected, setSelected] = useState<DetectionRecord | null>(null)
  const [showInspectForm, setShowInspectForm] = useState(false)

  // Manual flow inspection form state
  const [srcIp, setSrcIp] = useState('192.168.1.100')
  const [dstIp, setDstIp] = useState('192.168.1.1')
  const [dstPort, setDstPort] = useState(80)
  const [flowDuration, setFlowDuration] = useState(12000)
  const [fwdPackets, setFwdPackets] = useState(85)
  const [bwdPackets, setBwdPackets] = useState(4)
  const [flowPktRate, setFlowPktRate] = useState(25000)
  const [synCount, setSynCount] = useState(12)
  const [error, setError] = useState<string | null>(null)
  const [loading, setLoading] = useState(false)

  const historyQ = useQuery({
    queryKey: ['detection-workbench', search, severityFilter],
    queryFn: async () => {
      const params = new URLSearchParams({ page: '1', page_size: '30' })
      if (search) params.set('search', search)
      if (severityFilter) params.set('severity', severityFilter)
      return (await api.get<{ items: DetectionRecord[] }>(`/api/detection/history?${params}`)).data.items
    },
  })

  useEffect(() => {
    if (!selected && historyQ.data && historyQ.data.length > 0) {
      setSelected(historyQ.data[0])
    }
  }, [historyQ.data, selected])

  const selectDetection = async (rec: DetectionRecord) => {
    setSelected(rec)
    if (rec.id) {
      try {
        const full = (await api.get<DetectionRecord>(`/api/detection/${rec.id}`)).data
        setSelected(full)
      } catch {
        // Keep summary record if detail fetch fails
      }
    }
  }

  const runPrediction = async (e: React.FormEvent) => {
    e.preventDefault()
    setError(null)
    setLoading(true)
    try {
      const res = await api.post<DetectionRecord>('/api/detection/predict', {
        source_ip: srcIp,
        destination_ip: dstIp,
        destination_port: dstPort,
        protocol: 'TCP',
        features: {
          'Destination Port': dstPort,
          'Flow Duration': flowDuration,
          'Total Fwd Packets': fwdPackets,
          'Total Backward Packets': bwdPackets,
          'Flow Packets/s': flowPktRate,
          'SYN Flag Count': synCount,
        },
      })
      setSelected(res.data)
      setShowInspectForm(false)
      notify({ type: 'success', title: 'Flow Analyzed', message: `${res.data.attack_category} (Risk ${res.data.risk_score})` })
      queryClient.invalidateQueries({ queryKey: ['detection-workbench'] })
    } catch (err) {
      setError(extractErrorMessage(err, 'Detection failed'))
    } finally {
      setLoading(false)
    }
  }

  const handleFileUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0]
    if (!file) return
    setError(null)
    setLoading(true)
    try {
      const form = new FormData()
      form.append('file', file)
      const res = await api.post<{ rows_analyzed: number; detections: DetectionRecord[] }>(
        '/api/detection/upload?max_rows=100',
        form,
        { headers: { 'Content-Type': 'multipart/form-data' } }
      )
      notify({ type: 'success', title: 'CSV Batch Complete', message: `${res.data.rows_analyzed} flows analyzed` })
      if (res.data.detections?.length > 0) setSelected(res.data.detections[0])
      queryClient.invalidateQueries({ queryKey: ['detection-workbench'] })
    } catch (err) {
      setError(extractErrorMessage(err, 'CSV analysis failed'))
    } finally {
      setLoading(false)
    }
  }

  return (
    <div className="space-y-5">
      <PageHeader
        title="Threat Detection Workbench"
        subtitle="Master-detail threat investigation across 5 AI models, SHAP feature attribution, and MITRE ATT&CK evidence"
        actions={
          isAnalystOrAdmin && (
            <div className="flex flex-wrap items-center gap-2">
              <button onClick={() => setShowInspectForm((v) => !v)} className="soc-btn-primary">
                <SlidersHorizontal className="w-3.5 h-3.5" /> Inspect Flow
              </button>
              <label className="soc-btn-secondary cursor-pointer">
                <Upload className="w-3.5 h-3.5 text-[#2DD4BF]" />
                <span>{loading ? 'Analyzing...' : 'Upload Flow CSV'}</span>
                <input type="file" accept=".csv" onChange={handleFileUpload} className="hidden" />
              </label>
            </div>
          )
        }
      />

      {error && <ErrorBanner message={error} onDismiss={() => setError(null)} />}

      {showInspectForm && (
        <form onSubmit={runPrediction} className="soc-card p-4 space-y-3">
          <div className="text-[13px] font-semibold text-[#ECEEF2]">Manual Flow Feature Inspection</div>
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-[12px]">
            <div>
              <label className="block text-[#9CA3AF] mb-1">Source IP</label>
              <input value={srcIp} onChange={(e) => setSrcIp(e.target.value)} className="soc-input w-full" />
            </div>
            <div>
              <label className="block text-[#9CA3AF] mb-1">Destination IP</label>
              <input value={dstIp} onChange={(e) => setDstIp(e.target.value)} className="soc-input w-full" />
            </div>
            <div>
              <label className="block text-[#9CA3AF] mb-1">Destination Port</label>
              <input type="number" value={dstPort} onChange={(e) => setDstPort(Number(e.target.value))} className="soc-input w-full" />
            </div>
            <div>
              <label className="block text-[#9CA3AF] mb-1">Flow Duration (us)</label>
              <input type="number" value={flowDuration} onChange={(e) => setFlowDuration(Number(e.target.value))} className="soc-input w-full" />
            </div>
            <div>
              <label className="block text-[#9CA3AF] mb-1">Total Fwd Packets</label>
              <input type="number" value={fwdPackets} onChange={(e) => setFwdPackets(Number(e.target.value))} className="soc-input w-full" />
            </div>
            <div>
              <label className="block text-[#9CA3AF] mb-1">Total Bwd Packets</label>
              <input type="number" value={bwdPackets} onChange={(e) => setBwdPackets(Number(e.target.value))} className="soc-input w-full" />
            </div>
            <div>
              <label className="block text-[#9CA3AF] mb-1">Flow Packets/s</label>
              <input type="number" value={flowPktRate} onChange={(e) => setFlowPktRate(Number(e.target.value))} className="soc-input w-full" />
            </div>
            <div>
              <label className="block text-[#9CA3AF] mb-1">SYN Flag Count</label>
              <input type="number" value={synCount} onChange={(e) => setSynCount(Number(e.target.value))} className="soc-input w-full" />
            </div>
          </div>
          <div className="flex justify-end gap-2">
            <button type="button" onClick={() => setShowInspectForm(false)} className="soc-btn-secondary">Cancel</button>
            <button type="submit" disabled={loading} className="soc-btn-primary">
              <Search className="w-3.5 h-3.5" /> Run Hybrid Detection
            </button>
          </div>
        </form>
      )}

      {/* Master-Detail Split */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
        {/* Left: Detections List */}
        <div className="xl:col-span-5 space-y-3">
          <div className="soc-card p-3 flex flex-wrap gap-2">
            <SearchBar value={search} onChange={setSearch} placeholder="Search IP or attack..." className="flex-1 min-w-[160px]" />
            <FilterDropdown
              value={severityFilter}
              onChange={setSeverityFilter}
              options={[
                { label: 'All Severities', value: '' },
                { label: 'CRITICAL', value: 'CRITICAL' },
                { label: 'HIGH', value: 'HIGH' },
                { label: 'MEDIUM', value: 'MEDIUM' },
                { label: 'LOW', value: 'LOW' },
              ]}
            />
          </div>

          <div className="soc-card divide-y divide-[#232732] max-h-[680px] overflow-y-auto">
            {(historyQ.data || []).length === 0 ? (
              <div className="p-6">
                <EmptyState title="No Detections Yet" message="Inspect a flow or upload a CSV to populate threat detections." />
              </div>
            ) : (
              (historyQ.data || []).map((rec) => {
                const isSel = selected?.id === rec.id
                return (
                  <button
                    key={rec.id ?? `${rec.source_ip}-${rec.detected_at}`}
                    onClick={() => selectDetection(rec)}
                    className={`w-full text-left p-3.5 transition-colors space-y-1.5 ${
                      isSel ? 'bg-[#1C2028] border-l-2 border-l-[#5E6AD2]' : 'hover:bg-[#111318]'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-[12px] text-[#ECEEF2]">
                        {rec.source_ip} → {rec.destination_ip}:{rec.destination_port}
                      </span>
                      <SeverityBadge severity={rec.severity} />
                    </div>
                    <div className="flex items-center justify-between gap-2 text-[11px]">
                      <div className="flex items-center gap-2">
                        <PredictionBadge prediction={rec.prediction} />
                        <span className="text-[#9CA3AF]">{rec.attack_category}</span>
                      </div>
                      <span className="font-mono text-[#ECEEF2]">Risk {rec.risk_score}</span>
                    </div>
                  </button>
                )
              })
            )}
          </div>
        </div>

        {/* Right: Detailed Investigation Panel */}
        <div className="xl:col-span-7 soc-card p-5 space-y-5">
          {selected ? (
            <>
              <div className="flex flex-wrap items-start justify-between gap-3 pb-4 border-b border-[#232732]">
                <div>
                  <div className="text-[11px] font-mono text-[#2DD4BF]">
                    Detection #{selected.id || 'LIVE'} • {selected.detection_category || selected.prediction}
                  </div>
                  <h2 className="text-[18px] font-semibold text-[#ECEEF2] mt-0.5">{selected.attack_category}</h2>
                  <div className="text-[12px] text-[#9CA3AF] font-mono mt-0.5">
                    {selected.source_ip} → {selected.destination_ip}:{selected.destination_port} ({selected.protocol}) • {formatTimestamp(selected.detected_at)}
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  <SeverityBadge severity={selected.severity} />
                  <span className="px-2.5 py-1 rounded bg-[#1C2028] border border-[#2F3543] font-mono text-[12px] font-semibold text-[#ECEEF2]">
                    Risk {selected.risk_score}/100
                  </span>
                </div>
              </div>

              {/* Per-Model Evidence Cards */}
              <div>
                <div className="text-[11px] uppercase tracking-wider text-[#6B7280] font-semibold mb-2">
                  Model-by-Model Evidence
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2.5 text-[12px]">
                  {MODEL_ORDER.map((mName) => {
                    const mInfo = selected.model_breakdown?.[mName] as Record<string, unknown> | undefined
                    return (
                      <div key={mName} className="bg-[#111318] border border-[#232732] rounded-md p-2.5">
                        <div className="font-mono text-[11px] text-[#9CA3AF]">{mName}</div>
                        {mInfo ? (
                          <div className="mt-1">
                            {mInfo.predicted_class ? (
                              <div className="text-[#ECEEF2] font-medium">
                                {String(mInfo.predicted_class)}{' '}
                                <span className="text-[#2DD4BF] font-mono">
                                  ({(Number(mInfo.confidence || 0) * 100).toFixed(1)}%)
                                </span>
                              </div>
                            ) : (
                              <div className="text-[#ECEEF2] font-medium">
                                Score:{' '}
                                <span className="text-[#FCD34D] font-mono">
                                  {Number(mInfo.anomaly_score || 0).toFixed(4)}
                                </span>
                              </div>
                            )}
                          </div>
                        ) : (
                          <div className="text-[11px] text-[#6B7280] mt-1">Unavailable / Not executed</div>
                        )}
                      </div>
                    )
                  })}
                </div>
              </div>

              {/* MITRE Mappings */}
              {selected.mitre_mappings && selected.mitre_mappings.length > 0 && (
                <div>
                  <div className="text-[11px] uppercase tracking-wider text-[#6B7280] font-semibold mb-2">
                    MITRE ATT&amp;CK Evidence
                  </div>
                  <div className="space-y-1.5">
                    {selected.mitre_mappings.map((m) => (
                      <div key={m.technique_id} className="p-2.5 rounded-md bg-[#111318] border border-[#232732] text-[12px]">
                        <span className="font-mono text-[#A5B4FC] font-semibold mr-2">{m.technique_id}</span>
                        <span className="text-[#ECEEF2] font-medium">{m.technique_name}</span>
                        <span className="text-[#6B7280] ml-2">({m.tactic} • {m.evidence_type})</span>
                        <div className="text-[11px] text-[#9CA3AF] mt-0.5">{m.reason}</div>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              <ShapExplanationPanel explanation={selected.explanation} />
            </>
          ) : (
            <EmptyState
              title="Select a Detection"
              message="Choose any detection event on the left to inspect per-model outputs, SHAP feature attributions, and MITRE mappings."
            />
          )}
        </div>
      </div>
    </div>
  )
}
