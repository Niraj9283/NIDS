import React, { useEffect, useState } from 'react'
import { useLocation, useNavigate } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { Bell, ChevronRight, Clock, LogOut, Menu, Palette, Search, User as UserIcon } from 'lucide-react'
import { api } from '../../services/api'
import { useAuth } from '../../context/AuthContext'
import { LiveStatusIndicator } from '../common/SeverityBadge'
import { NotificationPanel } from './NotificationPanel'
import { NAV_GROUPS } from './AppSidebar'
import type { MonitoringStatus } from '../../types'

export const TopNavigation: React.FC<{
  onOpenMobileMenu: () => void
  wsConnected: boolean
  wsStale?: boolean
}> = ({ onOpenMobileMenu, wsConnected, wsStale = false }) => {
  const { user, logout } = useAuth()
  const location = useLocation()
  const navigate = useNavigate()
  const [searchQuery, setSearchQuery] = useState('')
  const [notifOpen, setNotifOpen] = useState(false)
  const [profileOpen, setProfileOpen] = useState(false)
  const [compactTheme, setCompactTheme] = useState(false)
  const [clockUtc, setClockUtc] = useState(() => new Date().toISOString().slice(11, 19) + ' UTC')

  useEffect(() => {
    const timer = window.setInterval(() => {
      setClockUtc(new Date().toISOString().slice(11, 19) + ' UTC')
    }, 1000)
    return () => window.clearInterval(timer)
  }, [])

  const monQ = useQuery({
    queryKey: ['topbar-monitoring-status'],
    queryFn: async () => (await api.get<MonitoringStatus>('/api/monitoring/status')).data,
    refetchInterval: 10000,
  })

  const overviewQ = useQuery({
    queryKey: ['topbar-alert-count'],
    queryFn: async () => (await api.get<{ open_alerts: number }>('/api/dashboard/overview')).data,
    refetchInterval: 15000,
  })

  // Resolve current breadcrumb from route
  let currentGroup = 'OVERVIEW'
  let currentLabel = 'Dashboard'
  for (const grp of NAV_GROUPS) {
    const match = grp.items.find((it) =>
      it.end ? location.pathname === it.to : location.pathname.startsWith(it.to)
    )
    if (match) {
      currentGroup = grp.title
      currentLabel = match.label
      break
    }
  }

  const handleSearch = (e: React.FormEvent) => {
    e.preventDefault()
    const q = searchQuery.trim()
    navigate(q ? `/logs?search=${encodeURIComponent(q)}` : '/logs')
  }

  const openAlerts = overviewQ.data?.open_alerts ?? 0

  return (
    <header className="h-[52px] bg-[#101216]/95 backdrop-blur-md border-b border-[#232732] px-4 lg:px-6 flex items-center justify-between gap-4 sticky top-0 z-30">
      {/* Left: Mobile toggle & Breadcrumb */}
      <div className="flex items-center gap-3 min-w-0">
        <button
          onClick={onOpenMobileMenu}
          aria-label="Open menu"
          className="lg:hidden p-1.5 rounded-md text-[#9CA3AF] hover:text-[#ECEEF2] hover:bg-[#1C2028]"
        >
          <Menu className="w-5 h-5" />
        </button>

        <nav className="flex items-center gap-1.5 text-[12px] min-w-0">
          <span className="text-[#6B7280] font-medium hidden sm:inline tracking-wide">
            {currentGroup}
          </span>
          <ChevronRight className="w-3.5 h-3.5 text-[#6B7280] hidden sm:inline" />
          <span className="text-[#ECEEF2] font-medium truncate">{currentLabel}</span>
        </nav>
      </div>

      {/* Center: Global Search */}
      <form onSubmit={handleSearch} className="hidden md:flex flex-1 max-w-sm relative">
        <Search className="w-3.5 h-3.5 text-[#6B7280] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
        <input
          type="text"
          value={searchQuery}
          onChange={(e) => setSearchQuery(e.target.value)}
          placeholder="Search IP, attack category, or flow..."
          className="w-full bg-[#0B0C0F] border border-[#232732] hover:border-[#2F3543] focus:border-[#5E6AD2] rounded-md pl-8 pr-3 py-1.5 text-[12px] text-[#ECEEF2] placeholder-[#6B7280] focus:outline-none transition-colors"
        />
      </form>

      {/* Right: Status, Notifications, Profile */}
      <div className="flex items-center gap-2 relative">
        <div className="hidden sm:flex items-center gap-2">
          <LiveStatusIndicator
            status={monQ.data?.status || 'STOPPED'}
            mode={monQ.data?.mode}
          />
          {monQ.data?.interface && (
            <span
              title="Active capture interface"
              className="hidden lg:inline-flex items-center px-2 py-1 rounded bg-[#15181E] border border-[#232732] text-[11px] font-mono text-[#2DD4BF] max-w-[140px] truncate"
            >
              {monQ.data.interface}
            </span>
          )}
          <span
            title={wsConnected ? 'WebSocket real-time stream connected' : 'WebSocket reconnecting with exponential backoff'}
            className={`hidden xl:inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full border text-[11px] font-medium ${
              wsConnected && !wsStale
                ? 'bg-[#15181E] border-[#232732] text-[#9CA3AF]'
                : 'bg-[#FBBF24]/10 border-[#FBBF24]/30 text-[#FCD34D]'
            }`}
          >
            <span className={`w-1.5 h-1.5 rounded-full ${wsConnected && !wsStale ? 'bg-[#2DD4BF]' : 'bg-[#FBBF24]'}`} />
            {wsConnected && !wsStale ? 'WS Live' : wsStale ? 'Stale / Syncing' : 'WS Syncing'}
          </span>
          <span
            title="Current UTC SOC Clock"
            className="hidden 2xl:inline-flex items-center gap-1 px-2 py-1 rounded bg-[#15181E] border border-[#232732] text-[11px] font-mono text-[#9CA3AF]"
          >
            <Clock className="w-3 h-3 text-[#6B7280]" />
            {clockUtc}
          </span>
          <button
            type="button"
            onClick={() => {
              setCompactTheme((prev) => {
                const next = !prev
                document.documentElement.dataset.socDensity = next ? 'compact' : 'standard'
                return next
              })
            }}
            title={compactTheme ? 'Switch to standard dark SOC contrast' : 'Switch to high-contrast compact SOC theme'}
            aria-label="Theme settings"
            className="p-1.5 rounded-md bg-[#15181E] border border-[#232732] hover:border-[#2F3543] text-[#9CA3AF] hover:text-[#ECEEF2] transition-colors"
          >
            <Palette className="w-4 h-4" />
          </button>
        </div>

        {/* Notifications */}
        <div className="relative">
          <button
            onClick={() => {
              setNotifOpen((v) => !v)
              setProfileOpen(false)
            }}
            aria-label="Notifications"
            className="relative p-1.5 rounded-md bg-[#15181E] border border-[#232732] hover:border-[#2F3543] text-[#9CA3AF] hover:text-[#ECEEF2] transition-colors"
          >
            <Bell className="w-4 h-4" />
            {openAlerts > 0 && (
              <span className="absolute -top-1 -right-1 min-w-[16px] h-4 px-1 rounded-full bg-[#F43F5E] text-white text-[10px] font-semibold flex items-center justify-center">
                {openAlerts > 99 ? '99+' : openAlerts}
              </span>
            )}
          </button>
          <NotificationPanel open={notifOpen} onClose={() => setNotifOpen(false)} />
        </div>

        {/* Profile Menu */}
        <div className="relative">
          <button
            onClick={() => {
              setProfileOpen((v) => !v)
              setNotifOpen(false)
            }}
            className="flex items-center gap-2 px-2.5 py-1.5 rounded-md bg-[#15181E] border border-[#232732] hover:border-[#2F3543] text-[12px] text-[#ECEEF2] transition-colors"
          >
            <UserIcon className="w-3.5 h-3.5 text-[#9CA3AF]" />
            <span className="hidden sm:inline font-medium">{user?.username}</span>
          </button>

          {profileOpen && (
            <div className="absolute right-0 top-10 w-52 bg-[#15181E] border border-[#2F3543] rounded-lg shadow-2xl p-1.5 z-50 text-[12px]">
              <div className="px-2.5 py-2 border-b border-[#232732]">
                <div className="font-medium text-[#ECEEF2] truncate">{user?.full_name}</div>
                <div className="text-[11px] text-[#6B7280]">{user?.role}</div>
              </div>
              <button
                onClick={() => {
                  setProfileOpen(false)
                  navigate('/profile')
                }}
                className="w-full text-left px-2.5 py-1.5 rounded-md text-[#9CA3AF] hover:text-[#ECEEF2] hover:bg-[#1C2028] mt-1"
              >
                Profile &amp; Security
              </button>
              <button
                onClick={() => {
                  setProfileOpen(false)
                  navigate('/settings')
                }}
                className="w-full text-left px-2.5 py-1.5 rounded-md text-[#9CA3AF] hover:text-[#ECEEF2] hover:bg-[#1C2028] mt-0.5"
              >
                System Settings
              </button>
              <button
                onClick={async () => {
                  setProfileOpen(false)
                  await logout()
                  navigate('/login', { replace: true })
                }}
                className="w-full text-left px-2.5 py-1.5 rounded-md text-[#FDA4AF] hover:bg-[#F43F5E]/10 mt-0.5 flex items-center gap-2"
              >
                <LogOut className="w-3.5 h-3.5" />
                Sign Out
              </button>
            </div>
          )}
        </div>
      </div>
    </header>
  )
}
