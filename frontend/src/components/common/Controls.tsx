import React from 'react'
import { Search } from 'lucide-react'

export const SearchBar: React.FC<{
  value: string
  onChange: (val: string) => void
  placeholder?: string
  className?: string
}> = ({ value, onChange, placeholder = 'Search...', className = '' }) => (
  <div className={`relative ${className}`}>
    <Search className="w-3.5 h-3.5 text-[#6B7280] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
    <input
      type="text"
      value={value}
      onChange={(e) => onChange(e.target.value)}
      placeholder={placeholder}
      className="soc-input w-full pl-8 pr-3 py-1.5 text-[13px]"
    />
  </div>
)

export const FilterDropdown: React.FC<{
  value: string
  onChange: (val: string) => void
  options: Array<{ label: string; value: string }>
  ariaLabel?: string
}> = ({ value, onChange, options, ariaLabel }) => (
  <select
    aria-label={ariaLabel}
    value={value}
    onChange={(e) => onChange(e.target.value)}
    className="soc-input py-1.5 text-[13px]"
  >
    {options.map((opt) => (
      <option key={opt.value} value={opt.value}>
        {opt.label}
      </option>
    ))}
  </select>
)

export const TimeRangeSelector: React.FC<{
  value: string
  onChange: (val: string) => void
  options: Array<{ label: string; value: string }>
}> = ({ value, onChange, options }) => (
  <div className="inline-flex items-center bg-[#0E1014] border border-[#232732] rounded-md p-0.5">
    {options.map((opt) => (
      <button
        key={opt.value}
        type="button"
        onClick={() => onChange(opt.value)}
        className={`px-2.5 py-1 rounded text-[11px] font-medium transition-colors duration-150 ${
          value === opt.value
            ? 'bg-[#1C2028] text-[#ECEEF2] border border-[#2F3543]'
            : 'text-[#9CA3AF] hover:text-[#ECEEF2] border border-transparent'
        }`}
      >
        {opt.label}
      </button>
    ))}
  </div>
)
