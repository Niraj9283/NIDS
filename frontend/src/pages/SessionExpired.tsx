import React from 'react'
import { Link } from 'react-router-dom'
import { Clock, LogIn } from 'lucide-react'
import { useAuth } from '../context/AuthContext'

export const SessionExpired: React.FC = () => {
  const { clearSessionExpired } = useAuth()

  return (
    <div className="min-h-screen bg-[#0B0C0F] text-[#ECEEF2] flex items-center justify-center p-4">
      <div className="w-full max-w-md soc-card p-6 space-y-4 text-center">
        <div className="w-12 h-12 rounded-full bg-[#FBBF24]/15 border border-[#FBBF24]/30 flex items-center justify-center mx-auto">
          <Clock className="w-6 h-6 text-[#FCD34D]" />
        </div>
        <h1 className="text-[18px] font-semibold text-[#ECEEF2]">Session Expired</h1>
        <p className="text-[13px] text-[#9CA3AF]">
          Your authenticated SentinelX session has expired or been revoked. Please sign in again to continue.
        </p>
        <Link
          to="/login"
          onClick={() => clearSessionExpired()}
          className="soc-btn-primary w-full justify-center inline-flex"
        >
          <LogIn className="w-4 h-4" />
          Sign In Again
        </Link>
      </div>
    </div>
  )
}
