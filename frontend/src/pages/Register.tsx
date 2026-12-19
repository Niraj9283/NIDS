import React, { useState } from 'react'
import { Link, Navigate, useNavigate } from 'react-router-dom'
import { Shield, UserPlus } from 'lucide-react'
import { useAuth } from '../context/AuthContext'
import { extractErrorMessage } from '../services/api'
import { ErrorBanner } from '../components/common/EmptyState'

export const Register: React.FC = () => {
  const { user, loading, register } = useAuth()
  const navigate = useNavigate()
  const [username, setUsername] = useState('')
  const [fullName, setFullName] = useState('')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [submitting, setSubmitting] = useState(false)
  const [error, setError] = useState<string | null>(null)

  if (!loading && user) {
    return <Navigate to="/" replace />
  }

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    setSubmitting(true)
    setError(null)
    try {
      await register({
        username: username.trim(),
        full_name: fullName.trim(),
        email: email.trim(),
        password,
      })
      navigate('/', { replace: true })
    } catch (err) {
      setError(extractErrorMessage(err, 'Registration failed'))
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
            <h1 className="text-[18px] font-semibold text-[#ECEEF2]">Create SentinelX Account</h1>
            <p className="text-[12px] text-[#9CA3AF]">New accounts are provisioned with read-only VIEWER access</p>
          </div>
        </div>

        {error && <ErrorBanner message={error} onDismiss={() => setError(null)} />}

        <form onSubmit={handleSubmit} className="space-y-3.5 text-[13px]">
          <div>
            <label htmlFor="reg-username" className="block text-[#9CA3AF] mb-1 text-[12px]">
              Username
            </label>
            <input
              id="reg-username"
              type="text"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              placeholder="soc_analyst"
              className="soc-input w-full"
              required
            />
          </div>
          <div>
            <label htmlFor="reg-fullname" className="block text-[#9CA3AF] mb-1 text-[12px]">
              Full Name
            </label>
            <input
              id="reg-fullname"
              type="text"
              value={fullName}
              onChange={(e) => setFullName(e.target.value)}
              placeholder="Alex Rivera"
              className="soc-input w-full"
              required
            />
          </div>
          <div>
            <label htmlFor="reg-email" className="block text-[#9CA3AF] mb-1 text-[12px]">
              Email
            </label>
            <input
              id="reg-email"
              type="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="analyst@organization.com"
              className="soc-input w-full"
              required
            />
          </div>
          <div>
            <label htmlFor="reg-password" className="block text-[#9CA3AF] mb-1 text-[12px]">
              Password (min 8 chars, 1 uppercase, 1 digit)
            </label>
            <input
              id="reg-password"
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="••••••••"
              className="soc-input w-full"
              required
            />
          </div>

          <button type="submit" disabled={submitting} className="soc-btn-primary w-full justify-center">
            <UserPlus className="w-4 h-4" />
            {submitting ? 'Creating account...' : 'Register'}
          </button>
        </form>

        <div className="pt-3 border-t border-[#232732] text-center text-[12px] text-[#9CA3AF]">
          Already have an account?{' '}
          <Link to="/login" className="text-[#7C86E8] hover:underline font-medium">
            Sign In
          </Link>
        </div>
      </div>
    </div>
  )
}
