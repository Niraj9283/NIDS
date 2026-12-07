import React from 'react'

interface PageHeaderProps {
  title: string
  subtitle?: string
  meta?: React.ReactNode
  actions?: React.ReactNode
}

export const PageHeader: React.FC<PageHeaderProps> = ({ title, subtitle, meta, actions }) => (
  <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-3 pb-4 border-b border-[#232732]">
    <div className="min-w-0">
      <div className="flex flex-wrap items-center gap-3">
        <h1 className="text-[21px] leading-tight font-semibold tracking-tight text-[#ECEEF2]">
          {title}
        </h1>
        {meta}
      </div>
      {subtitle && <p className="text-[13px] text-[#9CA3AF] mt-1">{subtitle}</p>}
    </div>
    {actions && <div className="flex flex-wrap items-center gap-2 shrink-0">{actions}</div>}
  </div>
)
