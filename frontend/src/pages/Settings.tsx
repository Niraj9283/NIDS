import React, { useEffect, useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { Save } from 'lucide-react'
import { api, extractErrorMessage } from '../services/api'
import { useAuth } from '../context/AuthContext'
import { useToast } from '../components/common/ToastContext'
import { formatTimestamp } from '../utils/formatters'
import { PageHeader } from '../components/common/PageHeader'
import { ErrorBanner } from '../components/common/EmptyState'
import type { User } from '../types'

interface SettingsPayload {
  app_name: string
  environment: string
  enable_gpu: boolean
  ips_mode: string
  firewall_adapter: string
  protected_ips: string[]
  detection_weights: {
    xgboost: number
    ft_transformer: number
    lstm: number
    autoencoder: number
  }
  autoencoder_threshold?: number | null
  recent_system_logs: Array<{ id: number; level: string; category: string; message: string; created_at: string }>
}

export const Settings: React.FC = () => {
  const { isAdmin } = useAuth()
  const { notify } = useToast()
  const queryClient = useQueryClient()
  const [ipsMode, setIpsMode] = useState('DETECTION_ONLY')
  const [aeThreshold, setAeThreshold] = useState('')
  const [error, setError] = useState<string | null>(null)

  const settingsQ = useQuery({
    queryKey: ['system-settings'],
    queryFn: async () => (await api.get<SettingsPayload>('/api/settings')).data,
  })

  const usersQ = useQuery({
    queryKey: ['admin-users'],
    enabled: isAdmin,
    queryFn: async () => (await api.get<User[]>('/api/auth/users')).data,
  })

  useEffect(() => {
    if (settingsQ.data) {
      setIpsMode(settingsQ.data.ips_mode)
      if (settingsQ.data.autoencoder_threshold != null) {
        setAeThreshold(String(settingsQ.data.autoencoder_threshold))
      }
    }
  }, [settingsQ.data])

  const saveSettings = async (e: React.FormEvent) => {
    e.preventDefault()
    setError(null)
    try {
      await api.patch('/api/settings', {
        ips_mode: ipsMode,
        autoencoder_threshold: aeThreshold ? Number(aeThreshold) : null,
      })
      notify({ type: 'success', title: 'Settings Saved', message: `IPS mode: ${ipsMode}` })
      queryClient.invalidateQueries({ queryKey: ['system-settings'] })
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to save settings'))
    }
  }

  const updateUserRole = async (userId: number, role: string) => {
    setError(null)
    try {
      await api.patch(`/api/auth/users/${userId}`, { role })
      notify({ type: 'info', title: 'Role Updated', message: `Assigned ${role}` })
      queryClient.invalidateQueries({ queryKey: ['admin-users'] })
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to update user role'))
    }
  }

  return (
    <div className="space-y-5">
      <PageHeader
        title="System Settings & Access Control"
        subtitle="Configure IPS policy, anomaly calibration threshold, user RBAC roles, and inspect audit trails"
      />

      {error && <ErrorBanner message={error} onDismiss={() => setError(null)} />}

      <form onSubmit={saveSettings} className="soc-card p-4 space-y-4 text-[12px]">
        <h2 className="text-[14px] font-semibold text-[#ECEEF2]">Prevention &amp; Detection Thresholds</h2>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div>
            <label className="block text-[#9CA3AF] mb-1">IPS Operating Mode</label>
            <select value={ipsMode} disabled={!isAdmin} onChange={(e) => setIpsMode(e.target.value)} className="soc-input w-full">
              <option value="DETECTION_ONLY">DETECTION_ONLY (Default)</option>
              <option value="ALERT_ONLY">ALERT_ONLY</option>
              <option value="MANUAL_PREVENTION">MANUAL_PREVENTION</option>
              <option value="CONTROLLED_AUTOMATIC_PREVENTION">CONTROLLED_AUTOMATIC_PREVENTION</option>
            </select>
          </div>
          <div>
            <label className="block text-[#9CA3AF] mb-1">Autoencoder Anomaly Threshold</label>
            <input
              type="number"
              step="0.0001"
              disabled={!isAdmin}
              value={aeThreshold}
              onChange={(e) => setAeThreshold(e.target.value)}
              placeholder="Not calibrated"
              className="soc-input w-full font-mono"
            />
          </div>
        </div>
        {isAdmin && (
          <button type="submit" className="soc-btn-primary">
            <Save className="w-3.5 h-3.5" /> Save Configuration
          </button>
        )}
      </form>

      {isAdmin && usersQ.data && (
        <div className="soc-card p-4 space-y-3">
          <h2 className="text-[14px] font-semibold text-[#ECEEF2]">User Role Management (RBAC)</h2>
          <div className="overflow-x-auto">
            <table className="min-w-full text-[12px] divide-y divide-[#232732]">
              <thead>
                <tr className="text-[#6B7280] text-left">
                  <th className="py-2 pr-3">Username</th>
                  <th className="py-2 pr-3">Full Name</th>
                  <th className="py-2 pr-3">Email</th>
                  <th className="py-2">Role</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#232732]/70">
                {usersQ.data.map((u) => (
                  <tr key={u.id}>
                    <td className="py-2 pr-3 font-mono">{u.username}</td>
                    <td className="py-2 pr-3">{u.full_name}</td>
                    <td className="py-2 pr-3 text-[#9CA3AF]">{u.email}</td>
                    <td className="py-2">
                      <select
                        value={u.role}
                        onChange={(e) => updateUserRole(u.id, e.target.value)}
                        className="soc-input py-1 px-2 text-[12px]"
                      >
                        <option value="SUPER_ADMIN">SUPER_ADMIN</option>
                        <option value="SECURITY_ADMIN">SECURITY_ADMIN</option>
                        <option value="SECURITY_ANALYST">SECURITY_ANALYST</option>
                        <option value="VIEWER">VIEWER</option>
                      </select>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      <div className="soc-card p-4 space-y-3">
        <h2 className="text-[14px] font-semibold text-[#ECEEF2]">Recent System Audit Logs</h2>
        <div className="space-y-1.5 text-[12px]">
          {(settingsQ.data?.recent_system_logs || []).map((l) => (
            <div key={l.id} className="flex flex-wrap justify-between px-3 py-2 rounded-md bg-[#111318] border border-[#232732]">
              <span>
                <span className="text-[#2DD4BF] font-mono mr-2">[{l.category}]</span>
                <span className="text-[#ECEEF2]">{l.message}</span>
              </span>
              <span className="text-[#6B7280] text-[11px]">{formatTimestamp(l.created_at)}</span>
            </div>
          ))}
        </div>
      </div>
    </div>
  )
}
