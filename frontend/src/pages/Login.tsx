import React, { useState } from 'react'
import { Link, Navigate, useNavigate } from 'react-router-dom'
import { Lock, Shield, UserCheck } from 'lucide-react'
import { useAuth } from '../context/AuthContext'
import { extractErrorMessage } from '../services/api'
import { ErrorBanner } from '../components/common/EmptyState'

export const Login: React.FC = () => {
  const { user, loading, login } = useAuth()
  const navigate = useNavigate()
  const [identifier, setIdentifier] = useState('')
  const [password, setPassword] = useState('')
  const [submitting, setSubmitting] = useState(false)
  const [error, setError] = useState<string | null>(null)

  if (!loading && user) {
    return <Navigate to="/" replace />
  }

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!identifier.trim() || !password) {
      setError('Please enter your email or username and password.')
      return
    }
    setSubmitting(true)
    setError(null)
    try {
      await login(identifier, password)
      navigate('/', { replace: true })
    } catch (err) {
      setError(extractErrorMessage(err, 'Authentication failed'))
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
            <h1 className="text-[18px] font-semibold text-[#ECEEF2]">SentinelX SOC</h1>
            <p className="text-[12px] text-[#9CA3AF]">AI-Powered Network Intrusion Detection</p>
          </div>
        </div>

        {error && <ErrorBanner message={error} onDismiss={() => setError(null)} />}

        <form onSubmit={handleSubmit} className="space-y-4 text-[13px]">
          <div>
            <label htmlFor="login-identifier" className="block text-[#9CA3AF] mb-1 text-[12px]">
              Email or Username
            </label>
            <input
              id="login-identifier"
              type="text"
              autoComplete="username"
              value={identifier}
              onChange={(e) => setIdentifier(e.target.value)}
              placeholder="analyst@organization.com or username"
              className="soc-input w-full"
              required
            />
          </div>
          <div>
            <label htmlFor="login-password" className="block text-[#9CA3AF] mb-1 text-[12px]">
              Password
            </label>
            <input
              id="login-password"
              type="password"
              autoComplete="current-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="••••••••"
              className="soc-input w-full"
              required
            />
          </div>

          <button type="submit" disabled={submitting} className="soc-btn-primary w-full justify-center">
            {submitting ? <UserCheck className="w-4 h-4 animate-pulse" /> : <Lock className="w-4 h-4" />}
            {submitting ? 'Signing in...' : 'Sign In'}
          </button>
        </form>

        <div className="pt-3 border-t border-[#232732] flex items-center justify-between text-[12px] text-[#9CA3AF]">
          <Link to="/forgot-password" className="text-[#9CA3AF] hover:text-[#ECEEF2] hover:underline">
            Forgot password?
          </Link>
          <span>
            Need an account?{' '}
            <Link to="/register" className="text-[#7C86E8] hover:underline font-medium">
              Register
            </Link>
          </span>
        </div>
      </div>
    </div>
  )
}
