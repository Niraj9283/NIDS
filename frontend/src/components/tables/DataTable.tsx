import React from 'react'

export interface TableColumn<T> {
  key: string
  header: string
  render: (row: T) => React.ReactNode
  className?: string
}

export function DataTable<T>({
  columns,
  rows,
  rowKey,
  onRowClick,
  compact = false,
}: {
  columns: TableColumn<T>[]
  rows: T[]
  rowKey: (row: T, index: number) => string | number
  onRowClick?: (row: T) => void
  compact?: boolean
}) {
  const pad = compact ? 'px-3 py-2' : 'px-4 py-2.5'
  return (
    <div className="overflow-x-auto border border-[#232732] rounded-lg bg-[#15181E]">
      <table className="min-w-full divide-y divide-[#232732] text-[13px]">
        <thead className="bg-[#111318]">
          <tr>
            {columns.map((c) => (
              <th
                key={c.key}
                className={`${pad} text-left text-[11px] font-medium uppercase tracking-wider text-[#6B7280] ${
                  c.className || ''
                }`}
              >
                {c.header}
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="divide-y divide-[#232732]/75">
          {rows.map((r, idx) => (
            <tr
              key={rowKey(r, idx)}
              onClick={() => onRowClick?.(r)}
              className={`transition-colors duration-150 ${
                onRowClick ? 'hover:bg-[#1C2028] cursor-pointer' : 'hover:bg-[#181B22]'
              }`}
            >
              {columns.map((c) => (
                <td
                  key={c.key}
                  className={`${pad} text-[#ECEEF2] whitespace-nowrap tabular-nums ${
                    c.className || ''
                  }`}
                >
                  {c.render(r)}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}
