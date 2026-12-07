import React from 'react'
import { NavLink } from 'react-router-dom'
import {
  Activity,
  BarChart3,
  ChevronLeft,
  ChevronRight,
  Cpu,
  Crosshair,
  Database,
  FileText,
  FolderKanban,
  Globe,
  HelpCircle,
  LayoutDashboard,
  ListFilter,
  LogOut,
  Network,
  Radar,
  Settings,
  ShieldAlert,
  ShieldBan,
  Waves,
  X,
  type LucideIcon,
} from 'lucide-react'
import { useAuth } from '../../context/AuthContext'

interface NavItem {
  to: string
  label: string
  icon: LucideIcon
  end?: boolean
}

interface NavGroup {
  title: string
  items: NavItem[]
}

export const NAV_GROUPS: NavGroup[] = [
  {
    title: 'OVERVIEW',
    items: [{ to: '/', label: 'Dashboard', icon: LayoutDashboard, end: true }],
  },
  {
    title: 'MONITOR',
    items: [
      { to: '/monitoring', label: 'Live Monitoring', icon: Activity },
      { to: '/flows', label: 'Network Flows', icon: Network },
      { to: '/detection', label: 'Threat Detection', icon: Radar },
      { to: '/unknown-threats', label: 'Unknown Threats', icon: HelpCircle },
    ],
  },
  {
    title: 'INVESTIGATE',
    items: [
      { to: '/logs', label: 'Intrusion Logs', icon: ListFilter },
      { to: '/incidents', label: 'Incident Management', icon: FolderKanban },
      { to: '/behaviour', label: 'Behaviour Analysis', icon: Waves },
      { to: '/threat-intel', label: 'Threat Intelligence', icon: Globe },
      { to: '/mitre', label: 'MITRE ATT&CK', icon: Crosshair },
    ],
  },
  {
    title: 'INTELLIGENCE',
    items: [
      { to: '/models', label: 'AI Model Analytics', icon: BarChart3 },
      { to: '/datasets', label: 'Dataset Intelligence', icon: Database },
    ],
  },
  {
    title: 'RESPOND',
    items: [
      { to: '/prevention', label: 'Prevention', icon: ShieldBan },
      { to: '/reports', label: 'Reports', icon: FileText },
    ],
  },
  {
    title: 'SYSTEM',
    items: [
      { to: '/system-health', label: 'System Health', icon: Cpu },
      { to: '/settings', label: 'Settings', icon: Settings },
    ],
  },
]

export const AppSidebar: React.FC<{
  collapsed: boolean
  onToggleCollapse: () => void
  mobileOpen: boolean
  onCloseMobile: () => void
}> = ({ collapsed, onToggleCollapse, mobileOpen, onCloseMobile }) => {
  const { user, logout } = useAuth()
  const initials = (user?.full_name || user?.username || 'OP')
    .split(/\s+/)
    .map((p) => p[0])
    .join('')
    .slice(0, 2)
    .toUpperCase()

  return (
    <>
      {mobileOpen && (
        <div
          className="fixed inset-0 z-40 bg-black/65 backdrop-blur-[1px] lg:hidden"
          onClick={onCloseMobile}
        />
      )}
      <aside
        className={`fixed inset-y-0 left-0 z-50 bg-[#101216] border-r border-[#232732] flex flex-col transition-all duration-200 lg:static lg:translate-x-0 shrink-0 ${
          collapsed ? 'w-[68px]' : 'w-[244px]'
        } ${mobileOpen ? 'translate-x-0' : '-translate-x-full'}`}
      >
        {/* Brand Header */}
        <div className="h-[52px] px-3.5 border-b border-[#232732] flex items-center justify-between gap-2">
          <div className="flex items-center gap-2.5 min-w-0">
            <div className="w-7 h-7 rounded-md bg-[#1C2028] border border-[#2F3543] flex items-center justify-center shrink-0">
              <ShieldAlert className="w-3.5 h-3.5 text-[#A5B4FC]" />
            </div>
            {!collapsed && (
              <div className="min-w-0">
                <div className="flex items-center gap-1.5">
                  <span className="font-semibold tracking-tight text-[13.5px] text-[#ECEEF2]">
                    SentinelX
                  </span>
                  <span className="px-1.5 py-0.5 rounded text-[9px] font-medium uppercase tracking-wider bg-[#1C2028] border border-[#2F3543] text-[#9CA3AF]">
                    SOC
                  </span>
                </div>
                <div className="text-[10px] text-[#6B7280] truncate">Network Defense Console</div>
              </div>
            )}
          </div>

          <button
            onClick={onToggleCollapse}
            title={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
            className="hidden lg:flex p-1.5 rounded-md text-[#6B7280] hover:text-[#ECEEF2] hover:bg-[#1C2028] transition-colors"
          >
            {collapsed ? <ChevronRight className="w-3.5 h-3.5" /> : <ChevronLeft className="w-3.5 h-3.5" />}
          </button>

          <button
            onClick={onCloseMobile}
            className="lg:hidden p-1.5 rounded-md text-[#9CA3AF] hover:text-white"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Grouped Navigation */}
        <nav className="flex-1 px-2.5 py-3.5 space-y-5 overflow-y-auto">
          {NAV_GROUPS.map((group) => (
            <div key={group.title} className="space-y-1">
              {!collapsed && (
                <div className="px-2.5 pb-0.5 text-[10px] font-medium uppercase tracking-[0.08em] text-[#6B7280]">
                  {group.title}
                </div>
              )}
              <div className="space-y-0.5">
                {group.items.map(({ to, label, icon: Icon, end }) => (
                  <NavLink
                    key={to}
                    to={to}
                    end={end}
                    title={collapsed ? label : undefined}
                    onClick={onCloseMobile}
                    className={({ isActive }) =>
                      `relative flex items-center gap-2.5 px-2.5 py-[7px] rounded-md text-[13px] transition-colors duration-150 ${
                        collapsed ? 'justify-center' : ''
                      } ${
                        isActive
                          ? 'bg-[#1C2028] text-[#ECEEF2] font-medium'
                          : 'text-[#9CA3AF] hover:text-[#ECEEF2] hover:bg-[#15181E]'
                      }`
                    }
                  >
                    {({ isActive }) => (
                      <>
                        {isActive && !collapsed && (
                          <span className="absolute left-0 top-1.5 bottom-1.5 w-[2px] rounded-r bg-[#5E6AD2]" />
                        )}
                        <Icon
                          className={`w-4 h-4 shrink-0 ${
                            isActive ? 'text-[#A5B4FC]' : 'text-[#6B7280]'
                          }`}
                        />
                        {!collapsed && <span className="truncate">{label}</span>}
                      </>
                    )}
                  </NavLink>
                ))}
              </div>
            </div>
          ))}
        </nav>

        {/* Bottom User Profile */}
        <div className="p-3 border-t border-[#232732] bg-[#0B0C0F]/50">
          {!collapsed ? (
            <div className="space-y-2.5">
              <div className="flex items-center gap-2.5">
                <div className="w-7 h-7 rounded-full bg-[#1C2028] border border-[#2F3543] flex items-center justify-center text-[11px] font-semibold text-[#ECEEF2] shrink-0">
                  {initials}
                </div>
                <div className="min-w-0 flex-1">
                  <div className="text-[12px] font-medium text-[#ECEEF2] truncate">{user?.full_name}</div>
                  <div className="text-[11px] text-[#6B7280] truncate">@{user?.username}</div>
                </div>
                <span className="px-1.5 py-0.5 rounded text-[10px] font-medium bg-[#1C2028] border border-[#2F3543] text-[#9CA3AF] shrink-0">
                  {user?.role}
                </span>
              </div>
              <button
                onClick={logout}
                className="w-full flex items-center justify-center gap-2 px-3 py-1.5 rounded-md text-[12px] font-medium text-[#9CA3AF] hover:text-[#ECEEF2] bg-[#15181E] hover:bg-[#1C2028] border border-[#232732] transition-colors duration-150"
              >
                <LogOut className="w-3.5 h-3.5" />
                Sign Out
              </button>
            </div>
          ) : (
            <button
              onClick={logout}
              title={`Sign Out (@${user?.username})`}
              className="w-full flex items-center justify-center p-2 rounded-md text-[#9CA3AF] hover:text-[#ECEEF2] hover:bg-[#1C2028]"
            >
              <LogOut className="w-4 h-4" />
            </button>
          )}
        </div>
      </aside>
    </>
  )
}
