import React from 'react'
import { useQuery } from '@tanstack/react-query'
import { useNavigate } from 'react-router-dom'
import { Bell, X } from 'lucide-react'
import { api } from '../../services/api'
import { SeverityBadge } from '../common/SeverityBadge'
import { formatTimestamp } from '../../utils/formatters'
import type { AlertItem } from '../../types'

export const NotificationPanel: React.FC<{
  open: boolean
  onClose: () => void
}> = ({ open, onClose }) => {
  const navigate = useNavigate()
  const alertsQ = useQuery({
    queryKey: ['topbar-recent-alerts'],
    enabled: open,
    queryFn: async () => (await api.get<{ items: AlertItem[] }>('/api/dashboard/recent-alerts?limit=8')).data.items,
  })

  if (!open) return null

  return (
    <div className="absolute right-0 top-11 w-96 max-w-[calc(100vw-2rem)] bg-[#15181E] border border-[#2F3543] rounded-lg shadow-2xl z-50 overflow-hidden">
      <div className="px-4 py-3 border-b border-[#232732] flex items-center justify-between bg-[#111318]">
        <div className="flex items-center gap-2 text-[13px] font-semibold text-[#ECEEF2]">
          <Bell className="w-3.5 h-3.5 text-[#A5B4FC]" />
          <span>Recent Security Alerts</span>
        </div>
        <button onClick={onClose} className="text-[#6B7280] hover:text-[#ECEEF2]">
          <X className="w-4 h-4" />
        </button>
      </div>

      <div className="max-h-80 overflow-y-auto divide-y divide-[#232732]">
        {(alertsQ.data || []).length === 0 ? (
          <div className="p-6 text-center text-[12px] text-[#6B7280]">
            No alerts generated yet.
          </div>
        ) : (
          (alertsQ.data || []).map((alert) => (
            <button
              key={alert.id}
              onClick={() => {
                onClose()
                navigate('/incidents')
              }}
              className="w-full text-left px-4 py-3 hover:bg-[#1C2028] transition-colors space-y-1"
            >
              <div className="flex items-center justify-between gap-2">
                <SeverityBadge severity={alert.severity} />
                <span className="text-[11px] text-[#6B7280]">{formatTimestamp(alert.created_at)}</span>
              </div>
              <div className="text-[12px] font-medium text-[#ECEEF2] truncate">{alert.title}</div>
              <div className="text-[11px] text-[#9CA3AF] truncate">{alert.description}</div>
            </button>
          ))
        )}
      </div>

      <div className="px-4 py-2.5 border-t border-[#232732] bg-[#111318] flex justify-between items-center text-[11px]">
        <button
          onClick={() => {
            onClose()
            navigate('/logs')
          }}
          className="text-[#A5B4FC] hover:underline font-medium"
        >
          View Intrusion Logs
        </button>
        <button
          onClick={() => {
            onClose()
            navigate('/incidents')
          }}
          className="text-[#9CA3AF] hover:text-[#ECEEF2]"
        >
          Open Incidents
        </button>
      </div>
    </div>
  )
}
