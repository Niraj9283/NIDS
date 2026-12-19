import React, { useState } from 'react'
import { Link } from 'react-router-dom'
import { Mail, Shield } from 'lucide-react'
import { api, extractErrorMessage } from '../services/api'
import { ErrorBanner } from '../components/common/EmptyState'

export const ForgotPassword: React.FC = () => {
  const [email, setEmail] = useState('')
  const [submitting, setSubmitting] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [sentMessage, setSentMessage] = useState<string | null>(null)

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    setSubmitting(true)
    setError(null)
    try {
      const res = await api.post<{ message: string }>('/api/auth/forgot-password', { email: email.trim() })
      setSentMessage(res.data.message)
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to request password reset'))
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
            <h1 className="text-[18px] font-semibold text-[#ECEEF2]">Forgot Password</h1>
            <p className="text-[12px] text-[#9CA3AF]">Request a secure password reset token</p>
          </div>
        </div>

        {error && <ErrorBanner message={error} onDismiss={() => setError(null)} />}

        {sentMessage ? (
          <div className="p-3.5 rounded-lg bg-[#2DD4BF]/10 border border-[#2DD4BF]/30 text-[12px] text-[#99F6E4] space-y-2">
            <p>{sentMessage}</p>
            <Link to="/reset-password" className="inline-block text-[#7C86E8] hover:underline font-medium">
              Proceed to Reset Password →
            </Link>
          </div>
        ) : (
          <form onSubmit={handleSubmit} className="space-y-4 text-[13px]">
            <div>
              <label htmlFor="forgot-email" className="block text-[#9CA3AF] mb-1 text-[12px]">
                Registered Email Address
              </label>
              <input
                id="forgot-email"
                type="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="analyst@organization.com"
                className="soc-input w-full"
                required
              />
            </div>
            <button type="submit" disabled={submitting} className="soc-btn-primary w-full justify-center">
              <Mail className="w-4 h-4" />
              {submitting ? 'Sending request...' : 'Request Reset Link'}
            </button>
          </form>
        )}

        <div className="pt-3 border-t border-[#232732] text-center text-[12px] text-[#9CA3AF]">
          Remembered your password?{' '}
          <Link to="/login" className="text-[#7C86E8] hover:underline font-medium">
            Back to Sign In
          </Link>
        </div>
      </div>
    </div>
  )
}
