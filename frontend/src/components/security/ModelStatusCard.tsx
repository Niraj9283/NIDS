import React from 'react'
import { StatusBadge } from '../common/SeverityBadge'
import type { ModelStatusItem } from '../../types'

const MODEL_LABELS: Record<string, { title: string; role: string }> = {
  xgboost: { title: 'XGBoost', role: 'Supervised Tabular Classifier' },
  ft_transformer: { title: 'FT-Transformer', role: 'Feature Tokenizer Attention' },
  lstm: { title: 'LSTM', role: 'Ordered Sequence Classifier' },
  autoencoder: { title: 'Autoencoder', role: 'Reconstruction Anomaly' },
  isolation_forest: { title: 'Isolation Forest', role: 'Tree Anomaly Baseline' },
}

export const ModelStatusCard: React.FC<{ model: ModelStatusItem }> = ({ model }) => {
  const meta = MODEL_LABELS[model.model_name] || { title: model.model_name, role: 'Detection Model' }
  const trained = model.status === 'TRAINED'

  return (
    <div className="bg-[#15181E] border border-[#232732] rounded-lg p-4 flex flex-col justify-between gap-3">
      <div className="flex items-start justify-between gap-2">
        <div>
          <div className="text-[13px] font-semibold text-[#ECEEF2]">{meta.title}</div>
          <div className="text-[11px] text-[#6B7280]">{meta.role}</div>
        </div>
        <StatusBadge status={trained ? 'AVAILABLE' : 'NOT_TRAINED'} />
      </div>

      {trained && model.metrics ? (
        <div className="grid grid-cols-3 gap-2 pt-2 border-t border-[#232732] text-[11px]">
          <div>
            <div className="text-[#6B7280]">Accuracy</div>
            <div className="font-mono font-semibold text-[#ECEEF2] tabular-nums">
              {(model.metrics.accuracy * 100).toFixed(2)}%
            </div>
          </div>
          <div>
            <div className="text-[#6B7280]">F1</div>
            <div className="font-mono font-semibold text-[#ECEEF2] tabular-nums">
              {(model.metrics.f1_score * 100).toFixed(2)}%
            </div>
          </div>
          <div>
            <div className="text-[#6B7280]">ROC-AUC</div>
            <div className="font-mono font-semibold text-[#2DD4BF] tabular-nums">
              {model.metrics.roc_auc != null ? model.metrics.roc_auc.toFixed(4) : 'N/A'}
            </div>
          </div>
        </div>
      ) : (
        <div className="pt-2 border-t border-[#232732] text-[12px] text-[#6B7280]">
          Model not trained.
        </div>
      )}
    </div>
  )
}
