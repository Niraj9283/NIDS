import React, { useEffect } from 'react'
import { X } from 'lucide-react'

interface DetailDrawerProps {
  open: boolean
  title: string
  subtitle?: string
  onClose: () => void
  children: React.ReactNode
}

export const DetailDrawer: React.FC<DetailDrawerProps> = ({
  open,
  title,
  subtitle,
  onClose,
  children,
}) => {
  useEffect(() => {
    if (!open) return
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose()
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [open, onClose])

  if (!open) return null

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/60 backdrop-blur-[2px]">
      <div className="flex-1" onClick={onClose} />
      <aside className="w-full max-w-xl bg-[#101216] border-l border-[#2F3543] h-full flex flex-col shadow-2xl">
        <div className="px-5 py-4 border-b border-[#232732] flex items-start justify-between gap-3 bg-[#15181E]">
          <div className="min-w-0">
            <h2 className="text-[15px] font-semibold text-[#ECEEF2] truncate">{title}</h2>
            {subtitle && <p className="text-[12px] text-[#9CA3AF] mt-0.5 truncate">{subtitle}</p>}
          </div>
          <button
            onClick={onClose}
            aria-label="Close panel"
            className="p-1.5 rounded-md text-[#9CA3AF] hover:text-[#ECEEF2] hover:bg-[#1C2028]"
          >
            <X className="w-4 h-4" />
          </button>
        </div>
        <div className="flex-1 overflow-y-auto p-5 space-y-5">{children}</div>
      </aside>
    </div>
  )
}
