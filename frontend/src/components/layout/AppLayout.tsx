import React, { useState } from 'react'
import { Outlet } from 'react-router-dom'
import { useAuth } from '../../context/AuthContext'
import { useWebSocket } from '../../hooks/useWebSocket'
import { AppSidebar } from './AppSidebar'
import { TopNavigation } from './TopNavigation'

export const AppLayout: React.FC = () => {
  const { user } = useAuth()
  const [collapsed, setCollapsed] = useState(false)
  const [mobileOpen, setMobileOpen] = useState(false)
  const { connected, stale } = useWebSocket('alerts', undefined, Boolean(user))

  return (
    <div className="min-h-screen bg-[#0B0C0F] text-[#ECEEF2] flex">
      <AppSidebar
        collapsed={collapsed}
        onToggleCollapse={() => setCollapsed((c) => !c)}
        mobileOpen={mobileOpen}
        onCloseMobile={() => setMobileOpen(false)}
      />

      <div className="flex-1 flex flex-col min-w-0">
        <TopNavigation
          onOpenMobileMenu={() => setMobileOpen(true)}
          wsConnected={connected}
          wsStale={stale}
        />

        <main className="flex-1 p-4 lg:p-6 overflow-y-auto">
          <div className="max-w-[1560px] mx-auto space-y-6">
            <Outlet />
          </div>
        </main>
      </div>
    </div>
  )
}
