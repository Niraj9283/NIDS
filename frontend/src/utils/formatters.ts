export function formatBytes(bytes: number): string {
  if (!bytes || bytes <= 0) return '0 B'
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  const i = Math.min(units.length - 1, Math.floor(Math.log(bytes) / Math.log(1024)))
  return `${(bytes / Math.pow(1024, i)).toFixed(i === 0 ? 0 : 1)} ${units[i]}`
}

export function formatDurationUs(us: number): string {
  if (!us || us <= 0) return '0 ms'
  if (us < 1000) return `${Math.round(us)} µs`
  const ms = us / 1000
  if (ms < 1000) return `${ms.toFixed(1)} ms`
  return `${(ms / 1000).toFixed(2)} s`
}

export function formatTimestamp(ts?: string | null): string {
  if (!ts) return '—'
  const d = new Date(ts)
  return Number.isNaN(d.getTime())
    ? ts
    : d.toLocaleString(undefined, {
        month: 'short',
        day: '2-digit',
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit',
      })
}

export function severityClasses(severity: string): string {
  switch (severity?.toUpperCase()) {
    case 'CRITICAL':
      return 'bg-[#F43F5E]/15 text-[#FDA4AF] border-[#F43F5E]/30'
    case 'HIGH':
      return 'bg-[#FB923C]/15 text-[#FDBA74] border-[#FB923C]/30'
    case 'MEDIUM':
      return 'bg-[#FBBF24]/10 text-[#FCD34D] border-[#FBBF24]/30'
    case 'LOW':
      return 'bg-[#5E6AD2]/15 text-[#A5B4FC] border-[#5E6AD2]/35'
    default:
      return 'bg-[#1C2028] text-[#9CA3AF] border-[#2F3543]'
  }
}

export function predictionClasses(prediction: string): string {
  switch (prediction?.toUpperCase()) {
    case 'MALICIOUS':
    case 'KNOWN_ATTACK':
      return 'bg-[#F43F5E]/15 text-[#FDA4AF] border-[#F43F5E]/30'
    case 'SUSPICIOUS':
    case 'SUSPICIOUS_UNKNOWN':
      return 'bg-[#FBBF24]/10 text-[#FCD34D] border-[#FBBF24]/30'
    case 'BENIGN':
      return 'bg-[#34D399]/10 text-[#6EE7B7] border-[#34D399]/25'
    default:
      return 'bg-[#1C2028] text-[#9CA3AF] border-[#2F3543]'
  }
}

export function statusClasses(status: string): string {
  switch (status?.toUpperCase()) {
    case 'TRAINED':
    case 'RUNNING':
    case 'HEALTHY':
    case 'CONNECTED':
    case 'RESOLVED':
    case 'CLOSED':
    case 'AVAILABLE':
      return 'bg-[#34D399]/10 text-[#6EE7B7] border-[#34D399]/25'
    case 'PAUSED':
    case 'DEGRADED':
    case 'INVESTIGATING':
    case 'CONTAINMENT_PENDING':
    case 'CONTAINED':
      return 'bg-[#FBBF24]/10 text-[#FCD34D] border-[#FBBF24]/30'
    case 'ERROR':
    case 'OPEN':
    case 'ACTIVE':
      return 'bg-[#F43F5E]/15 text-[#FDA4AF] border-[#F43F5E]/30'
    default:
      return 'bg-[#1C2028] text-[#9CA3AF] border-[#2F3543]'
  }
}
