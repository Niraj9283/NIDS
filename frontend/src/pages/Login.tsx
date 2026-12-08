import React, { useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { Lock, Mail, ShieldAlert } from 'lucide-react'
import { useAuth } from '../context/AuthContext'
import { extractErrorMessage } from '../services/api'
import { ErrorBanner } from '../components/common/EmptyState'

export const Login: React.FC = () => {
  const { login } = useAuth()
  const navigate = useNavigate()
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [submitting, setSubmitting] = useState(false)

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    setError(null)
    setSubmitting(true)
    try {
      await login(email, password)
      navigate('/', { replace: true })
    } catch (err) {
      setError(extractErrorMessage(err, 'Invalid email or password.'))
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <div className="min-h-screen bg-[#0B0C0F] text-[#ECEEF2] grid grid-cols-1 lg:grid-cols-12">
      {/* Left architectural overview panel */}
      <div className="hidden lg:flex lg:col-span-6 relative flex-col justify-between p-12 border-r border-[#232732] bg-[#101216] overflow-hidden">
        <div
          className="pointer-events-none absolute inset-0 opacity-40"
          style={{
            backgroundImage:
              'radial-gradient(circle at 20% 20%, rgba(94, 106, 210, 0.14), transparent 55%), radial-gradient(circle at 80% 85%, rgba(45, 212, 191, 0.08), transparent 50%)',
          }}
        />
        <div className="relative flex items-center gap-2.5">
          <div className="w-8 h-8 rounded-md bg-[#1C2028] border border-[#2F3543] flex items-center justify-center">
            <ShieldAlert className="w-4 h-4 text-[#A5B4FC]" />
          </div>
          <span className="text-[15px] font-semibold tracking-tight text-[#ECEEF2]">SentinelX</span>
          <span className="px-1.5 py-0.5 rounded text-[10px] font-medium uppercase tracking-wider bg-[#1C2028] border border-[#2F3543] text-[#9CA3AF]">
            SOC
          </span>
        </div>

        <div className="relative max-w-md space-y-5">
          <h2 className="text-[28px] leading-[1.2] font-semibold tracking-tight text-[#ECEEF2]">
            Network telemetry, anomaly detection, and incident response in one console.
          </h2>
          <p className="text-[14px] text-[#9CA3AF] leading-relaxed">
            Inspect live bidirectional flows, review ensemble SHAP attributions, correlate MITRE ATT&amp;CK evidence, and manage IPS containment safely.
          </p>
          <div className="grid grid-cols-3 gap-3 pt-3 border-t border-[#232732]">
            <div>
              <div className="text-[11px] uppercase tracking-wider text-[#6B7280]">Models</div>
              <div className="text-[14px] font-semibold font-mono text-[#ECEEF2] mt-0.5">5-Engine</div>
            </div>
            <div>
              <div className="text-[11px] uppercase tracking-wider text-[#6B7280]">Explainability</div>
              <div className="text-[14px] font-semibold font-mono text-[#2DD4BF] mt-0.5">SHAP + MITRE</div>
            </div>
            <div>
              <div className="text-[11px] uppercase tracking-wider text-[#6B7280]">Prevention</div>
              <div className="text-[14px] font-semibold font-mono text-[#ECEEF2] mt-0.5">Guarded IPS</div>
            </div>
          </div>
        </div>

        <div className="relative text-[12px] text-[#6B7280]">
          SentinelX Security Operations Console
        </div>
      </div>

      {/* Right authentication form */}
      <div className="lg:col-span-6 flex items-center justify-center p-6 sm:p-10">
        <div className="w-full max-w-[390px] bg-[#15181E] border border-[#232732] rounded-xl p-7 space-y-6 shadow-2xl">
          <div className="flex items-center gap-3">
            <div className="w-9 h-9 rounded-lg bg-[#1C2028] border border-[#2F3543] flex items-center justify-center shrink-0">
              <ShieldAlert className="w-4 h-4 text-[#A5B4FC]" />
            </div>
            <div>
              <h1 className="text-[18px] font-semibold text-[#ECEEF2] tracking-tight">SentinelX SOC</h1>
              <p className="text-[12px] text-[#9CA3AF]">Sign in to access operator telemetry</p>
            </div>
          </div>

          {error && <ErrorBanner message={error} onDismiss={() => setError(null)} />}

          <form onSubmit={handleSubmit} className="space-y-4">
            <div>
              <label className="block text-[12px] font-medium text-[#9CA3AF] mb-1.5">Email</label>
              <div className="relative">
                <Mail className="w-4 h-4 text-[#6B7280] absolute left-3 top-1/2 -translate-y-1/2" />
                <input
                  type="email"
                  required
                  autoComplete="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  className="soc-input w-full pl-9"
                  placeholder="operator@sentinelx.io"
                />
              </div>
            </div>
            <div>
              <label className="block text-[12px] font-medium text-[#9CA3AF] mb-1.5">Password</label>
              <div className="relative">
                <Lock className="w-4 h-4 text-[#6B7280] absolute left-3 top-1/2 -translate-y-1/2" />
                <input
                  type="password"
                  required
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  className="soc-input w-full pl-9"
                  placeholder="••••••••"
                />
              </div>
            </div>
            <button
              type="submit"
              disabled={submitting}
              className="soc-btn-primary w-full py-2.5"
            >
              {submitting ? 'Authenticating...' : 'Sign In'}
            </button>
          </form>

          <div className="text-[12px] text-[#6B7280] text-center pt-3 border-t border-[#232732]">
            New operator?{' '}
            <Link to="/register" className="text-[#A5B4FC] hover:underline font-medium">
              Create an account
            </Link>
          </div>
        </div>
      </div>
    </div>
  )
}
