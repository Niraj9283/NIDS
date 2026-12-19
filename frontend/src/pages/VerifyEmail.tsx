import React, { useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { CheckCircle2, Shield } from 'lucide-react'
import { api, extractErrorMessage } from '../services/api'
import { useAuth } from '../context/AuthContext'
import { ErrorBanner } from '../components/common/EmptyState'

export const VerifyEmail: React.FC = () => {
  const [params] = useSearchParams()
  const { user, refreshUser } = useAuth()
  const [token, setToken] = useState(params.get('token') || '')
  const [submitting, setSubmitting] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [verified, setVerified] = useState(false)

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    setSubmitting(true)
    setError(null)
    try {
      await api.post('/api/auth/verify-email', { token: token.trim() })
      setVerified(true)
      if (user) {
        await refreshUser()
      }
    } catch (err) {
      setError(extractErrorMessage(err, 'Email verification failed'))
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
            <h1 className="text-[18px] font-semibold text-[#ECEEF2]">Verify Email Address</h1>
            <p className="text-[12px] text-[#9CA3AF]">Confirm ownership of your SentinelX email</p>
          </div>
        </div>

        {error && <ErrorBanner message={error} onDismiss={() => setError(null)} />}

        {verified ? (
          <div className="p-3.5 rounded-lg bg-[#2DD4BF]/10 border border-[#2DD4BF]/30 text-[12px] text-[#99F6E4] space-y-2">
            <div className="flex items-center gap-2 font-medium">
              <CheckCircle2 className="w-4 h-4" />
              Email verified successfully.
            </div>
            <Link to={user ? '/' : '/login'} className="inline-block text-[#7C86E8] hover:underline font-medium">
              {user ? 'Return to Dashboard →' : 'Sign In →'}
            </Link>
          </div>
        ) : (
          <form onSubmit={handleSubmit} className="space-y-4 text-[13px]">
            <div>
              <label htmlFor="verify-token" className="block text-[#9CA3AF] mb-1 text-[12px]">
                Verification Token
              </label>
              <input
                id="verify-token"
                type="text"
                value={token}
                onChange={(e) => setToken(e.target.value)}
                placeholder="Paste email verification token"
                className="soc-input w-full font-mono text-[12px]"
                required
              />
            </div>
            <button type="submit" disabled={submitting} className="soc-btn-primary w-full justify-center">
              <CheckCircle2 className="w-4 h-4" />
              {submitting ? 'Verifying...' : 'Verify Email'}
            </button>
          </form>
        )}

        <div className="pt-3 border-t border-[#232732] text-center text-[12px] text-[#9CA3AF]">
          <Link to={user ? '/' : '/login'} className="text-[#7C86E8] hover:underline font-medium">
            {user ? 'Back to Dashboard' : 'Back to Sign In'}
          </Link>
        </div>
      </div>
    </div>
  )
}
