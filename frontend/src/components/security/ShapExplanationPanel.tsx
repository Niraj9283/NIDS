import React from 'react'
import type { DetectionExplanation } from '../../types'

export const ShapExplanationPanel: React.FC<{ explanation?: DetectionExplanation }> = ({ explanation }) => {
  if (!explanation) {
    return (
      <div className="text-[12px] text-[#9CA3AF] p-3 bg-[#111318] rounded-md border border-[#232732]">
        No SHAP feature attribution data available for this detection.
      </div>
    )
  }

  const maxAbs = Math.max(
    0.0001,
    ...(explanation.top_features || []).map((f) => Math.abs(f.shap_value))
  )

  return (
    <div className="space-y-3">
      <div className="text-[12px] text-[#ECEEF2] font-medium">{explanation.summary}</div>

      {explanation.reasons && explanation.reasons.length > 0 && (
        <ul className="space-y-1.5 text-[12px] text-[#9CA3AF] bg-[#0E1014] p-3 rounded-md border border-[#232732]">
          {explanation.reasons.map((r, i) => (
            <li key={i} className="flex items-start gap-2">
              <span className="text-[#2DD4BF] mt-0.5">•</span>
              <span>{r}</span>
            </li>
          ))}
        </ul>
      )}

      {explanation.top_features && explanation.top_features.length > 0 && (
        <div className="space-y-2">
          <div className="flex items-center justify-between text-[11px] uppercase tracking-wider text-[#6B7280] font-semibold">
            <span>Feature Attribution (SHAP)</span>
            <span>Impact Direction</span>
          </div>
          {explanation.top_features.map((item) => {
            const pct = Math.min(100, Math.round((Math.abs(item.shap_value) / maxAbs) * 100))
            const isPos = item.shap_value >= 0
            return (
              <div key={item.feature} className="space-y-1 bg-[#111318] p-2 rounded-md border border-[#232732]">
                <div className="flex justify-between items-center text-[12px] gap-2">
                  <span className="text-[#ECEEF2] font-mono truncate">{item.feature}</span>
                  <div className="flex items-center gap-2 shrink-0">
                    {item.feature_value !== undefined && item.feature_value !== null && (
                      <span className="text-[11px] text-[#9CA3AF] font-mono">val={String(item.feature_value)}</span>
                    )}
                    <span className="text-[11px] text-[#6B7280] font-mono">z={item.scaled_value.toFixed(2)}</span>
                    <span className={isPos ? 'text-[#FDA4AF] font-mono font-semibold' : 'text-[#6EE7B7] font-mono font-semibold'}>
                      {item.shap_value >= 0 ? '+' : ''}
                      {item.shap_value.toFixed(4)}
                    </span>
                  </div>
                </div>
                <div className="h-1.5 bg-[#0B0C0F] rounded-full overflow-hidden">
                  <div
                    className={`h-full rounded-full ${isPos ? 'bg-[#F43F5E]' : 'bg-[#34D399]'}`}
                    style={{ width: `${pct}%` }}
                  />
                </div>
              </div>
            )
          })}
        </div>
      )}

      {explanation.limitations && (
        <div className="text-[11px] text-[#6B7280] bg-[#0B0C0F] px-3 py-2 rounded border border-[#232732]">
          Limitation ({explanation.explanation_method || 'shap'}): {explanation.limitations}
        </div>
      )}
    </div>
  )
}
