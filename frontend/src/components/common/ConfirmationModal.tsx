import React, { useEffect } from 'react'
import { AlertTriangle, X } from 'lucide-react'

interface ConfirmationModalProps {
  open: boolean
  title: string
  description: string
  confirmLabel?: string
  danger?: boolean
  onConfirm: () => void
  onCancel: () => void
}

export const ConfirmationModal: React.FC<ConfirmationModalProps> = ({
  open,
  title,
  description,
  confirmLabel = 'Confirm',
  danger = true,
  onConfirm,
  onCancel,
}) => {
  useEffect(() => {
    if (!open) return
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onCancel()
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [open, onCancel])

  if (!open) return null

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 backdrop-blur-sm p-4">
      <div className="w-full max-w-md bg-[#15181E] border border-[#2F3543] rounded-lg p-5 space-y-4 shadow-2xl">
        <div className="flex items-start justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <div
              className={`p-2 rounded-md ${
                danger ? 'bg-[#F43F5E]/15 text-[#F43F5E]' : 'bg-[#5E6AD2]/15 text-[#A5B4FC]'
              }`}
            >
              <AlertTriangle className="w-4 h-4" />
            </div>
            <h3 className="text-[15px] font-semibold text-[#ECEEF2]">{title}</h3>
          </div>
          <button onClick={onCancel} className="text-[#6B7280] hover:text-[#ECEEF2]">
            <X className="w-4 h-4" />
          </button>
        </div>

        <p className="text-[13px] text-[#9CA3AF] leading-relaxed">{description}</p>

        <div className="flex items-center justify-end gap-2 pt-2 border-t border-[#232732]">
          <button type="button" onClick={onCancel} className="soc-btn-secondary">
            Cancel
          </button>
          <button
            type="button"
            onClick={onConfirm}
            className={danger ? 'soc-btn-danger' : 'soc-btn-primary'}
          >
            {confirmLabel}
          </button>
        </div>
      </div>
    </div>
  )
}
