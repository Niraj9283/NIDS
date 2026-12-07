import React from 'react'
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'

const TOOLTIP_STYLE = {
  backgroundColor: '#1C2028',
  borderColor: '#2F3543',
  borderRadius: '6px',
  fontSize: '12px',
  color: '#ECEEF2',
  boxShadow: '0 8px 24px rgba(0, 0, 0, 0.45)',
}

const SEVERITY_COLORS: Record<string, string> = {
  CRITICAL: '#F43F5E',
  HIGH: '#FB923C',
  MEDIUM: '#FBBF24',
  LOW: '#5E6AD2',
  INFORMATIONAL: '#6B7280',
}

const PALETTE = ['#5E6AD2', '#2DD4BF', '#FB923C', '#F43F5E', '#FBBF24', '#34D399', '#6B7280']

export const TrafficTimeSeriesChart: React.FC<{
  data: Array<{ timestamp: string; benign: number; suspicious: number; malicious: number; total?: number }>
  heightClass?: string
}> = ({ data, heightClass = 'h-64' }) => (
  <div className={`${heightClass} w-full`}>
    <ResponsiveContainer width="100%" height="100%">
      <AreaChart data={data} margin={{ top: 8, right: 12, left: -14, bottom: 0 }}>
        <defs>
          <linearGradient id="gradBenign" x1="0" y1="0" x2="0" y2="1">
            <stop offset="5%" stopColor="#34D399" stopOpacity={0.28} />
            <stop offset="95%" stopColor="#34D399" stopOpacity={0.01} />
          </linearGradient>
          <linearGradient id="gradSuspicious" x1="0" y1="0" x2="0" y2="1">
            <stop offset="5%" stopColor="#FBBF24" stopOpacity={0.32} />
            <stop offset="95%" stopColor="#FBBF24" stopOpacity={0.02} />
          </linearGradient>
          <linearGradient id="gradMalicious" x1="0" y1="0" x2="0" y2="1">
            <stop offset="5%" stopColor="#F43F5E" stopOpacity={0.38} />
            <stop offset="95%" stopColor="#F43F5E" stopOpacity={0.02} />
          </linearGradient>
        </defs>
        <CartesianGrid strokeDasharray="3 3" stroke="#232732" vertical={false} />
        <XAxis dataKey="timestamp" stroke="#6B7280" tick={{ fontSize: 11, fill: '#6B7280' }} tickLine={false} />
        <YAxis stroke="#6B7280" tick={{ fontSize: 11, fill: '#6B7280' }} tickLine={false} axisLine={false} />
        <Tooltip contentStyle={TOOLTIP_STYLE} />
        <Legend wrapperStyle={{ fontSize: 11, color: '#9CA3AF' }} />
        <Area
          type="monotone"
          dataKey="benign"
          stackId="1"
          stroke="#34D399"
          strokeWidth={1.75}
          fill="url(#gradBenign)"
          name="Benign"
        />
        <Area
          type="monotone"
          dataKey="suspicious"
          stackId="1"
          stroke="#FBBF24"
          strokeWidth={1.75}
          fill="url(#gradSuspicious)"
          name="Suspicious"
        />
        <Area
          type="monotone"
          dataKey="malicious"
          stackId="1"
          stroke="#F43F5E"
          strokeWidth={1.75}
          fill="url(#gradMalicious)"
          name="Malicious"
        />
      </AreaChart>
    </ResponsiveContainer>
  </div>
)

export const DistributionBarChart: React.FC<{
  data: Array<{ name: string; value: number }>
  color?: string
  colorBySeverity?: boolean
  heightClass?: string
}> = ({ data, color = '#5E6AD2', colorBySeverity = false, heightClass = 'h-60' }) => (
  <div className={`${heightClass} w-full`}>
    <ResponsiveContainer width="100%" height="100%">
      <BarChart data={data} margin={{ top: 8, right: 10, left: -16, bottom: 18 }}>
        <CartesianGrid strokeDasharray="3 3" stroke="#232732" vertical={false} />
        <XAxis
          dataKey="name"
          stroke="#6B7280"
          tick={{ fontSize: 11, fill: '#9CA3AF' }}
          tickLine={false}
          interval={0}
          angle={-15}
          textAnchor="end"
        />
        <YAxis stroke="#6B7280" tick={{ fontSize: 11, fill: '#6B7280' }} tickLine={false} axisLine={false} />
        <Tooltip contentStyle={TOOLTIP_STYLE} cursor={{ fill: 'rgba(255, 255, 255, 0.03)' }} />
        <Bar dataKey="value" radius={[3, 3, 0, 0]} name="Events" maxBarSize={38}>
          {data.map((entry, idx) => (
            <Cell
              key={idx}
              fill={colorBySeverity ? SEVERITY_COLORS[entry.name.toUpperCase()] || color : color}
            />
          ))}
        </Bar>
      </BarChart>
    </ResponsiveContainer>
  </div>
)

export const DistributionPieChart: React.FC<{
  data: Array<{ name: string; value: number }>
  colorBySeverity?: boolean
  heightClass?: string
}> = ({ data, colorBySeverity = false, heightClass = 'h-60' }) => (
  <div className={`${heightClass} w-full`}>
    <ResponsiveContainer width="100%" height="100%">
      <PieChart>
        <Pie
          data={data}
          dataKey="value"
          nameKey="name"
          cx="50%"
          cy="50%"
          innerRadius={52}
          outerRadius={80}
          paddingAngle={2}
          stroke="#15181E"
          strokeWidth={2}
        >
          {data.map((entry, idx) => (
            <Cell
              key={idx}
              fill={
                colorBySeverity
                  ? SEVERITY_COLORS[entry.name.toUpperCase()] || PALETTE[idx % PALETTE.length]
                  : PALETTE[idx % PALETTE.length]
              }
            />
          ))}
        </Pie>
        <Tooltip contentStyle={TOOLTIP_STYLE} />
        <Legend wrapperStyle={{ fontSize: 11, color: '#9CA3AF' }} />
      </PieChart>
    </ResponsiveContainer>
  </div>
)
