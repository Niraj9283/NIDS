import React, { useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { CheckCircle2, KeyRound, ShieldAlert, Trash2, UserCheck } from 'lucide-react'
import { Link } from 'react-router-dom'
import { api, extractErrorMessage } from '../services/api'
import { useAuth } from '../context/AuthContext'
import { useToast } from '../components/common/ToastContext'
import { PageHeader } from '../components/common/PageHeader'
import { ErrorBanner } from '../components/common/EmptyState'
import { formatTimestamp } from '../utils/formatters'
import type { UserSessionItem } from '../types'

export const ProfileSecurity: React.FC = () => {
  const { user, refreshUser } = useAuth()
  const { notify } = useToast()
  const queryClient = useQueryClient()

  const [fullName, setFullName] = useState(user?.full_name || '')
  const [currentPassword, setCurrentPassword] = useState('')
  const [newPassword, setNewPassword] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [savingProfile, setSavingProfile] = useState(false)
  const [changingPassword, setChangingPassword] = useState(false)

  const sessionsQ = useQuery({
    queryKey: ['auth-sessions'],
    queryFn: async () => (await api.get<{ items: UserSessionItem[] }>('/api/auth/sessions')).data.items,
  })

  const handleProfileSave = async (e: React.FormEvent) => {
    e.preventDefault()
    setSavingProfile(true)
    setError(null)
    try {
      await api.patch('/api/auth/me', { full_name: fullName.trim() })
      await refreshUser()
      notify({ type: 'success', title: 'Profile Updated' })
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to update profile'))
    } finally {
      setSavingProfile(false)
    }
  }

  const handleChangePassword = async (e: React.FormEvent) => {
    e.preventDefault()
    setChangingPassword(true)
    setError(null)
    try {
      await api.post('/api/auth/change-password', {
        current_password: currentPassword,
        new_password: newPassword,
      })
      setCurrentPassword('')
      setNewPassword('')
      notify({ type: 'success', title: 'Password Changed', message: 'Other sessions have been revoked.' })
      queryClient.invalidateQueries({ queryKey: ['auth-sessions'] })
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to change password'))
    } finally {
      setChangingPassword(false)
    }
  }

  const revokeSession = async (sessionId: string) => {
    setError(null)
    try {
      await api.delete(`/api/auth/sessions/${sessionId}`)
      notify({ type: 'info', title: 'Session Revoked' })
      queryClient.invalidateQueries({ queryKey: ['auth-sessions'] })
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to revoke session'))
    }
  }

  return (
    <div className="space-y-5">
      <PageHeader
        title="Profile & Security Settings"
        subtitle="Manage your operator profile, password, email verification, and active sessions"
      />

      {error && <ErrorBanner message={error} onDismiss={() => setError(null)} />}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <form onSubmit={handleProfileSave} className="soc-card p-4 space-y-4 text-[12px]">
          <div className="flex items-center justify-between">
            <h2 className="text-[14px] font-semibold text-[#ECEEF2]">Operator Profile</h2>
            <span className="px-2 py-0.5 rounded bg-[#5E6AD2]/15 border border-[#5E6AD2]/40 text-[#7C86E8] font-mono text-[11px]">
              {user?.role}
            </span>
          </div>
          <div className="space-y-3">
            <div>
              <label className="block text-[#9CA3AF] mb-1">Username</label>
              <input type="text" value={user?.username || ''} disabled className="soc-input w-full opacity-70" />
            </div>
            <div>
              <label className="block text-[#9CA3AF] mb-1">Email</label>
              <div className="flex items-center gap-2">
                <input type="text" value={user?.email || ''} disabled className="soc-input w-full opacity-70" />
                {user?.is_verified ? (
                  <span className="inline-flex items-center gap-1 text-[#2DD4BF] text-[11px] whitespace-nowrap">
                    <CheckCircle2 className="w-3.5 h-3.5" /> Verified
                  </span>
                ) : (
                  <Link to="/verify-email" className="inline-flex items-center gap-1 text-[#FCD34D] hover:underline text-[11px] whitespace-nowrap">
                    <ShieldAlert className="w-3.5 h-3.5" /> Verify Email
                  </Link>
                )}
              </div>
            </div>
            <div>
              <label className="block text-[#9CA3AF] mb-1">Full Name</label>
              <input
                type="text"
                value={fullName}
                onChange={(e) => setFullName(e.target.value)}
                className="soc-input w-full"
                required
              />
            </div>
          </div>
          <button type="submit" disabled={savingProfile} className="soc-btn-primary">
            <UserCheck className="w-3.5 h-3.5" />
            {savingProfile ? 'Saving...' : 'Save Profile'}
          </button>
        </form>

        <form onSubmit={handleChangePassword} className="soc-card p-4 space-y-4 text-[12px]">
          <h2 className="text-[14px] font-semibold text-[#ECEEF2]">Change Password</h2>
          <div className="space-y-3">
            <div>
              <label className="block text-[#9CA3AF] mb-1">Current Password</label>
              <input
                type="password"
                value={currentPassword}
                onChange={(e) => setCurrentPassword(e.target.value)}
                className="soc-input w-full"
                required
              />
            </div>
            <div>
              <label className="block text-[#9CA3AF] mb-1">New Password (min 8 chars, 1 uppercase, 1 digit)</label>
              <input
                type="password"
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                className="soc-input w-full"
                required
              />
            </div>
          </div>
          <button type="submit" disabled={changingPassword} className="soc-btn-primary">
            <KeyRound className="w-3.5 h-3.5" />
            {changingPassword ? 'Updating...' : 'Update Password'}
          </button>
        </form>
      </div>

      <div className="soc-card p-4 space-y-3 text-[12px]">
        <h2 className="text-[14px] font-semibold text-[#ECEEF2]">Active &amp; Recent Sessions</h2>
        {sessionsQ.isLoading && <p className="text-[#9CA3AF]">Loading sessions...</p>}
        {sessionsQ.isError && <ErrorBanner message={extractErrorMessage(sessionsQ.error, 'Failed to load sessions')} />}
        <div className="space-y-2">
          {(sessionsQ.data || []).map((s) => (
            <div
              key={s.session_id}
              className="flex flex-wrap items-center justify-between gap-2 px-3 py-2.5 rounded-md bg-[#111318] border border-[#232732]"
            >
              <div className="space-y-0.5">
                <div className="flex items-center gap-2">
                  <span className="font-mono text-[#ECEEF2]">{s.session_id.slice(0, 12)}...</span>
                  {s.is_current && (
                    <span className="px-1.5 py-0.5 rounded bg-[#2DD4BF]/15 text-[#2DD4BF] text-[10px]">Current</span>
                  )}
                  {s.is_revoked && (
                    <span className="px-1.5 py-0.5 rounded bg-[#F43F5E]/15 text-[#FDA4AF] text-[10px]">Revoked</span>
                  )}
                </div>
                <div className="text-[11px] text-[#6B7280]">
                  IP: {s.ip_address || 'unknown'} • Last activity: {s.last_activity_at ? formatTimestamp(s.last_activity_at) : '—'}
                </div>
              </div>
              {!s.is_revoked && !s.is_current && (
                <button
                  type="button"
                  onClick={() => revokeSession(s.session_id)}
                  className="px-2.5 py-1 rounded bg-[#F43F5E]/10 border border-[#F43F5E]/30 text-[#FDA4AF] hover:bg-[#F43F5E]/20 inline-flex items-center gap-1 text-[11px]"
                >
                  <Trash2 className="w-3 h-3" /> Revoke
                </button>
              )}
            </div>
          ))}
        </div>
      </div>
    </div>
  )
}
