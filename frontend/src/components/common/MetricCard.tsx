import React from 'react'
import type { LucideIcon } from 'lucide-react'

interface MetricCardProps {
  label: string
  value: string | number
  description?: string
  icon: LucideIcon
  tone?: 'accent' | 'cyan' | 'success' | 'warning' | 'high' | 'critical'
  loading?: boolean
}

const DOT_MAP = {
  accent: 'bg-[#5E6AD2]',
  cyan: 'bg-[#2DD4BF]',
  success: 'bg-[#34D399]',
  warning: 'bg-[#FBBF24]',
  high: 'bg-[#FB923C]',
  critical: 'bg-[#F43F5E]',
}

export const MetricCard: React.FC<MetricCardProps> = ({
  label,
  value,
  description,
  icon: Icon,
  tone = 'accent',
  loading = false,
}) => {
  if (loading) {
    return (
      <div className="bg-[#15181E] border border-[#232732] rounded-lg p-4 animate-pulse space-y-2">
        <div className="h-3 w-24 bg-[#1C2028] rounded" />
        <div className="h-7 w-16 bg-[#1C2028] rounded" />
        <div className="h-3 w-32 bg-[#1C2028] rounded" />
      </div>
    )
  }

  return (
    <div className="bg-[#15181E] border border-[#232732] hover:border-[#2F3543] rounded-lg p-4 transition-colors duration-150 flex flex-col justify-between gap-2 shadow-[0_1px_0_0_rgba(255,255,255,0.03)_inset]">
      <div className="flex items-center justify-between gap-2">
        <div className="flex items-center gap-2 min-w-0">
          <span className={`w-1.5 h-1.5 rounded-full shrink-0 ${DOT_MAP[tone]}`} />
          <span className="text-[12px] font-medium text-[#9CA3AF] truncate">{label}</span>
        </div>
        <Icon className="w-3.5 h-3.5 text-[#6B7280] shrink-0" />
      </div>
      <div className="text-[25px] leading-tight font-semibold text-[#ECEEF2] tracking-tight tabular-nums">
        {value}
      </div>
      {description && <div className="text-[11px] text-[#6B7280] truncate">{description}</div>}
    </div>
  )
}
