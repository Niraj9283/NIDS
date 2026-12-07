import React from 'react'
import { AlertCircle, Inbox, RefreshCw } from 'lucide-react'

export const EmptyState: React.FC<{
  title: string
  message: string
  action?: React.ReactNode
}> = ({ title, message, action }) => (
  <div className="border border-dashed border-[#2F3543] rounded-lg py-10 px-6 text-center bg-[#111318]/60">
    <div className="w-9 h-9 rounded-md bg-[#1C2028] border border-[#2F3543] flex items-center justify-center mx-auto mb-3">
      <Inbox className="w-4 h-4 text-[#6B7280]" />
    </div>
    <p className="text-[13px] font-medium text-[#ECEEF2]">{title}</p>
    <p className="text-[12px] text-[#9CA3AF] mt-1 max-w-md mx-auto">{message}</p>
    {action && <div className="mt-4">{action}</div>}
  </div>
)

export const ErrorBanner: React.FC<{
  message: string
  onDismiss?: () => void
  onRetry?: () => void
}> = ({ message, onDismiss, onRetry }) => (
  <div className="bg-[#F43F5E]/10 border border-[#F43F5E]/30 text-[#FDA4AF] px-4 py-3 rounded-lg flex items-center justify-between gap-3 text-[13px]">
    <div className="flex items-start gap-2.5 min-w-0">
      <AlertCircle className="w-4 h-4 text-[#F43F5E] shrink-0 mt-0.5" />
      <span className="break-words leading-relaxed">{message}</span>
    </div>
    <div className="flex items-center gap-2 shrink-0">
      {onRetry && (
        <button
          onClick={onRetry}
          className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-[#F43F5E]/20 hover:bg-[#F43F5E]/30 text-xs font-medium"
        >
          <RefreshCw className="w-3 h-3" /> Retry
        </button>
      )}
      {onDismiss && (
        <button onClick={onDismiss} className="text-xs text-[#FDA4AF] hover:text-white">
          Dismiss
        </button>
      )}
    </div>
  </div>
)

export const ErrorState = ErrorBanner
