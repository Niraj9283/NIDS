import React from 'react'
import { Link } from 'react-router-dom'

export const NotFound: React.FC = () => (
  <div className="min-h-screen bg-[#0B0C0F] flex flex-col items-center justify-center p-6 text-center">
    <h1 className="text-4xl font-bold text-[#ECEEF2] font-mono">404</h1>
    <p className="text-[13px] text-[#9CA3AF] mt-2">The requested SentinelX route was not found.</p>
    <Link to="/" className="soc-btn-primary mt-4">
      Return to SOC Dashboard
    </Link>
  </div>
)
