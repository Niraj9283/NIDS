import React from 'react'
import { formatTimestamp } from '../../utils/formatters'

const WORKFLOW_STAGES = [
  'OPEN',
  'INVESTIGATING',
  'CONTAINMENT_PENDING',
  'CONTAINED',
  'RESOLVED',
  'CLOSED',
]

export const IncidentWorkflowStepper: React.FC<{ currentStatus: string }> = ({ currentStatus }) => {
  const idx = WORKFLOW_STAGES.indexOf(currentStatus)
  return (
    <div className="grid grid-cols-3 sm:grid-cols-6 gap-1.5">
      {WORKFLOW_STAGES.map((stage, i) => {
        const active = i === idx
        const done = idx > i
        return (
          <div
            key={stage}
            className={`px-2 py-1.5 rounded border text-center text-[10px] font-semibold tracking-wide transition-colors ${
              active
                ? 'bg-[#5E6AD2]/20 border-[#5E6AD2] text-[#ECEEF2]'
                : done
                ? 'bg-[#34D399]/10 border-[#34D399]/30 text-[#6EE7B7]'
                : 'bg-[#0E1014] border-[#232732] text-[#6B7280]'
            }`}
          >
            {stage.replace('_', ' ')}
          </div>
        )
      })}
    </div>
  )
}

export const IncidentTimeline: React.FC<{
  events: Array<{ timestamp: string; actor: string; event: string }>
}> = ({ events }) => (
  <div className="space-y-2 border-l border-[#2F3543] pl-3 ml-1.5">
    {events.map((ev, i) => (
      <div key={i} className="relative text-[12px]">
        <span className="w-2 h-2 rounded-full bg-[#5E6AD2] absolute -left-[17px] top-1.5 ring-2 ring-[#15181E]" />
        <div className="text-[#ECEEF2]">
          <span className="text-[#2DD4BF] font-mono mr-1.5">@{ev.actor}</span>
          {ev.event}
        </div>
        <div className="text-[11px] text-[#6B7280]">{formatTimestamp(ev.timestamp)}</div>
      </div>
    ))}
  </div>
)
