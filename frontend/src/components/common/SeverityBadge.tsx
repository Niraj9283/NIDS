import React from 'react'
import { predictionClasses, severityClasses, statusClasses } from '../../utils/formatters'

export const SeverityBadge: React.FC<{ severity: string }> = ({ severity }) => (
  <span
    className={`inline-flex items-center px-2 py-0.5 rounded text-[11px] font-medium border tracking-wide ${severityClasses(
      severity
    )}`}
  >
    {severity}
  </span>
)

export const PredictionBadge: React.FC<{ prediction: string }> = ({ prediction }) => (
  <span
    className={`inline-flex items-center px-2 py-0.5 rounded text-[11px] font-medium border ${predictionClasses(
      prediction
    )}`}
  >
    {prediction}
  </span>
)

export const StatusBadge: React.FC<{ status: string }> = ({ status }) => (
  <span
    className={`inline-flex items-center px-2 py-0.5 rounded text-[11px] font-medium border ${statusClasses(
      status
    )}`}
  >
    {status}
  </span>
)

export const LiveStatusIndicator: React.FC<{ status: string; mode?: string }> = ({
  status,
  mode,
}) => {
  const isRunning = status === 'RUNNING'
  const isPaused = status === 'PAUSED'
  const isError = status === 'ERROR'

  const dotClass = isRunning
    ? 'bg-[#34D399]'
    : isPaused
    ? 'bg-[#FBBF24]'
    : isError
    ? 'bg-[#F43F5E]'
    : 'bg-[#6B7280]'

  const pillClass = isRunning
    ? 'bg-[#34D399]/10 text-[#6EE7B7] border-[#34D399]/25'
    : isPaused
    ? 'bg-[#FBBF24]/10 text-[#FCD34D] border-[#FBBF24]/25'
    : isError
    ? 'bg-[#F43F5E]/15 text-[#FDA4AF] border-[#F43F5E]/30'
    : 'bg-[#15181E] text-[#9CA3AF] border-[#232732]'

  return (
    <span
      className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full border text-[11px] font-medium ${pillClass}`}
    >
      <span className={`w-1.5 h-1.5 rounded-full ${dotClass}`} />
      <span>{status}</span>
      {mode && mode !== 'NONE' && <span className="text-[#6B7280]">• {mode}</span>}
    </span>
  )
}
