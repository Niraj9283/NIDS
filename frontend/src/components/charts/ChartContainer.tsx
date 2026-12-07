import React from 'react'

interface ChartContainerProps {
  title: string
  subtitle?: string
  actions?: React.ReactNode
  children: React.ReactNode
  className?: string
}

export const ChartContainer: React.FC<ChartContainerProps> = ({
  title,
  subtitle,
  actions,
  children,
  className = '',
}) => (
  <div
    className={`bg-[#15181E] border border-[#232732] rounded-lg p-4 flex flex-col shadow-[0_1px_0_0_rgba(255,255,255,0.03)_inset] ${className}`}
  >
    <div className="flex flex-wrap items-start justify-between gap-2 mb-3">
      <div>
        <h2 className="text-[13px] font-semibold text-[#ECEEF2]">{title}</h2>
        {subtitle && <p className="text-[11px] text-[#6B7280] mt-0.5">{subtitle}</p>}
      </div>
      {actions && <div className="shrink-0">{actions}</div>}
    </div>
    <div className="flex-1 min-h-0">{children}</div>
  </div>
)
