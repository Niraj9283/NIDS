import React from 'react'

export const LoadingSkeleton: React.FC<{ rows?: number; height?: string }> = ({
  rows = 4,
  height = 'h-10',
}) => (
  <div className="space-y-2 animate-pulse">
    {Array.from({ length: rows }).map((_, i) => (
      <div key={i} className={`${height} w-full bg-[#1C2028] rounded-md border border-[#232732]`} />
    ))}
  </div>
)
