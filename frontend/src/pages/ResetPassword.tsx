import React, { useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { KeyRound, Shield } from 'lucide-react'
import { api, extractErrorMessage } from '../services/api'
import { ErrorBanner } from '../components/common/EmptyState'

export const ResetPassword: React.FC = () => {
  const [params] = useSearchParams()
  const [token, setToken] = useState(params.get('token') || '')
  const [newPassword, setNewPassword] = useState('')
  const [submitting, setSubmitting] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [doneMessage, setDoneMessage] = useState<string | null>(null)

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    setSubmitting(true)
    setError(null)
    try {
      const res = await api.post<{ message: string }>('/api/auth/reset-password', {
        token: token.trim(),
        new_password: newPassword,
      })
      setDoneMessage(res.data.message)
    } catch (err) {
      setError(extractErrorMessage(err, 'Password reset failed'))
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <div className="min-h-screen bg-[#0B0C0F] text-[#ECEEF2] flex items-center justify-center p-4">
      <div className="w-full max-w-md soc-card p-6 space-y-5">
        <div className="flex items-center gap-3">
          <div className="w-10 h-10 rounded-lg bg-[#5E6AD2]/15 border border-[#5E6AD2]/40 flex items-center justify-center">
            <Shield className="w-5 h-5 text-[#7C86E8]" />
          </div>
          <div>
            <h1 className="text-[18px] font-semibold text-[#ECEEF2]">Reset Password</h1>
            <p className="text-[12px] text-[#9CA3AF]">Enter your reset token and choose a strong password</p>
          </div>
        </div>

        {error && <ErrorBanner message={error} onDismiss={() => setError(null)} />}

        {doneMessage ? (
          <div className="p-3.5 rounded-lg bg-[#2DD4BF]/10 border border-[#2DD4BF]/30 text-[12px] text-[#99F6E4] space-y-2">
            <p>{doneMessage}</p>
            <Link to="/login" className="inline-block text-[#7C86E8] hover:underline font-medium">
              Sign In with New Password →
            </Link>
          </div>
        ) : (
          <form onSubmit={handleSubmit} className="space-y-4 text-[13px]">
            <div>
              <label htmlFor="reset-token" className="block text-[#9CA3AF] mb-1 text-[12px]">
                Reset Token
              </label>
              <input
                id="reset-token"
                type="text"
                value={token}
                onChange={(e) => setToken(e.target.value)}
                placeholder="Paste password reset token"
                className="soc-input w-full font-mono text-[12px]"
                required
              />
            </div>
            <div>
              <label htmlFor="reset-password" className="block text-[#9CA3AF] mb-1 text-[12px]">
                New Password (min 8 chars, 1 uppercase, 1 digit)
              </label>
              <input
                id="reset-password"
                type="password"
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                placeholder="••••••••"
                className="soc-input w-full"
                required
              />
            </div>
            <button type="submit" disabled={submitting} className="soc-btn-primary w-full justify-center">
              <KeyRound className="w-4 h-4" />
              {submitting ? 'Resetting password...' : 'Reset Password'}
            </button>
          </form>
        )}

        <div className="pt-3 border-t border-[#232732] text-center text-[12px] text-[#9CA3AF]">
          <Link to="/login" className="text-[#7C86E8] hover:underline font-medium">
            Back to Sign In
          </Link>
        </div>
      </div>
    </div>
  )
}
