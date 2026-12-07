import React, { useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { ShieldAlert } from 'lucide-react'
import { useAuth } from '../context/AuthContext'
import { extractErrorMessage } from '../services/api'
import { ErrorBanner } from '../components/common/EmptyState'

export const Register: React.FC = () => {
  const { register } = useAuth()
  const navigate = useNavigate()
  const [username, setUsername] = useState('')
  const [email, setEmail] = useState('')
  const [fullName, setFullName] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [submitting, setSubmitting] = useState(false)

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    setError(null)
    setSubmitting(true)
    try {
      await register({ username, email, full_name: fullName, password })
      navigate('/', { replace: true })
    } catch (err) {
      setError(extractErrorMessage(err, 'Registration failed.'))
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <div className="min-h-screen bg-[#0B0C0F] text-[#ECEEF2] flex items-center justify-center p-4 relative overflow-hidden">
      <div
        className="pointer-events-none absolute inset-0 opacity-40"
        style={{
          backgroundImage:
            'radial-gradient(circle at 50% 15%, rgba(94, 106, 210, 0.14), transparent 55%)',
        }}
      />
      <div className="relative w-full max-w-[420px] bg-[#15181E] border border-[#232732] rounded-xl p-7 space-y-5 shadow-2xl">
        <div className="flex items-center gap-3">
          <div className="w-9 h-9 rounded-lg bg-[#1C2028] border border-[#2F3543] flex items-center justify-center shrink-0">
            <ShieldAlert className="w-4 h-4 text-[#A5B4FC]" />
          </div>
          <div>
            <h1 className="text-[18px] font-semibold text-[#ECEEF2] tracking-tight">Create SentinelX Account</h1>
            <p className="text-[12px] text-[#9CA3AF]">8+ characters, at least 1 uppercase letter &amp; 1 digit</p>
          </div>
        </div>

        {error && <ErrorBanner message={error} onDismiss={() => setError(null)} />}

        <form onSubmit={handleSubmit} className="space-y-3.5">
          <div>
            <label className="block text-[12px] font-medium text-[#9CA3AF] mb-1">Full Name</label>
            <input type="text" required minLength={2} value={fullName} onChange={(e) => setFullName(e.target.value)} className="soc-input w-full" />
          </div>
          <div>
            <label className="block text-[12px] font-medium text-[#9CA3AF] mb-1">Username</label>
            <input type="text" required minLength={3} value={username} onChange={(e) => setUsername(e.target.value)} className="soc-input w-full" />
          </div>
          <div>
            <label className="block text-[12px] font-medium text-[#9CA3AF] mb-1">Email</label>
            <input type="email" required value={email} onChange={(e) => setEmail(e.target.value)} className="soc-input w-full" />
          </div>
          <div>
            <label className="block text-[12px] font-medium text-[#9CA3AF] mb-1">Password</label>
            <input type="password" required minLength={8} value={password} onChange={(e) => setPassword(e.target.value)} className="soc-input w-full" />
          </div>
          <button type="submit" disabled={submitting} className="soc-btn-primary w-full py-2.5">
            {submitting ? 'Creating Account...' : 'Create Account'}
          </button>
        </form>

        <div className="text-[12px] text-[#6B7280] text-center pt-3 border-t border-[#232732]">
          Already registered?{' '}
          <Link to="/login" className="text-[#A5B4FC] hover:underline font-medium">
            Sign in
          </Link>
        </div>
      </div>
    </div>
  )
}
