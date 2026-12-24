import React, { useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { RefreshCw } from 'lucide-react'
import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import { api, extractErrorMessage } from '../services/api'
import { useAuth } from '../context/AuthContext'
import { useToast } from '../components/common/ToastContext'
import { PageHeader } from '../components/common/PageHeader'
import { EmptyState, ErrorBanner } from '../components/common/EmptyState'
import { DataTable } from '../components/tables/DataTable'
import { ChartContainer } from '../components/charts/ChartContainer'
import { DistributionBarChart } from '../components/charts/TrafficCharts'
import { ModelStatusCard } from '../components/security/ModelStatusCard'
import type { ModelStatusItem } from '../types'

interface ModelVersionRow {
  id: number
  model_name: string
  version_tag: string
  dataset_name: string
  training_samples: number
  status: string
  deployment_status?: string
  artifact_hash?: string
  is_active: boolean
  trained_at?: string | null
}

interface ModelMetricsPayload {
  models: ModelStatusItem[]
  versions?: ModelVersionRow[]
  dataset?: string | null
  splits?: { train_rows: number; val_rows: number; test_rows: number } | null
  global_shap_importance?: Array<{ feature: string; mean_abs_shap: number }>
  cross_day_evaluation?: {
    train_files: string[]
    test_files: string[]
    train_samples: number
    test_samples: number
    metrics: Record<string, number>
  } | null
  cross_dataset_evaluation?: {
    source_dataset: string
    targets: Record<string, { status: string; reason?: string }>
  } | null
  drift_status?: {
    drift_warnings_count?: number
    status?: string
    metrics?: Record<string, { recent_mean: number; baseline_mean: number; z_score: number }>
  } | null
}

type TabKey = 'comparison' | 'matrices' | 'calibration' | 'registry' | 'features' | 'experiments'

export const ModelAnalytics: React.FC = () => {
  const { isAdmin } = useAuth()
  const { notify } = useToast()
  const queryClient = useQueryClient()
  const [activeTab, setActiveTab] = useState<TabKey>('comparison')
  const [selectedMatrixModel, setSelectedMatrixModel] = useState('lstm')
  const [error, setError] = useState<string | null>(null)

  const metricsQ = useQuery({
    queryKey: ['model-metrics'],
    queryFn: async () => (await api.get<ModelMetricsPayload>('/api/models/metrics')).data,
  })

  const retrainStatusQ = useQuery({
    queryKey: ['model-retrain-status'],
    queryFn: async () =>
      (await api.get<{ status: string; progress_pct?: number; dataset?: string; error?: string; logs?: string[] }>('/api/models/retrain/status')).data,
    refetchInterval: 5000,
  })

  const handleRetrain = async () => {
    setError(null)
    try {
      await api.post('/api/models/retrain', {
        model_name: 'all',
        dataset_name: 'CIC-IDS2017',
        max_rows: 100000,
        epochs: 8,
      })
      notify({ type: 'info', title: 'Retraining Started', message: 'Background training job launched on CIC-IDS2017' })
      queryClient.invalidateQueries({ queryKey: ['model-metrics'] })
    } catch (err) {
      setError(extractErrorMessage(err, 'Retraining failed to start'))
    }
  }

  const handleApproveVersion = async (modelName: string, versionId: number) => {
    setError(null)
    try {
      await api.post(`/api/models/${modelName}/approve/${versionId}`)
      notify({ type: 'success', title: 'Model Version Activated', message: `${modelName} #${versionId}` })
      queryClient.invalidateQueries({ queryKey: ['model-metrics'] })
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to approve model version'))
    }
  }

  const handleRollbackModel = async (modelName: string) => {
    setError(null)
    try {
      await api.post(`/api/models/${modelName}/rollback`)
      notify({ type: 'info', title: 'Model Rolled Back', message: `${modelName} reverted to previous version` })
      queryClient.invalidateQueries({ queryKey: ['model-metrics'] })
    } catch (err) {
      setError(extractErrorMessage(err, 'Rollback failed'))
    }
  }

  const models = metricsQ.data?.models || []
  const comparisonChartData = models
    .filter((m) => m.status === 'TRAINED' && m.metrics)
    .map((m) => ({
      name: m.model_name,
      Accuracy: Number(((m.metrics!.accuracy || 0) * 100).toFixed(2)),
      F1: Number(((m.metrics!.f1_score || 0) * 100).toFixed(2)),
      ROC_AUC: Number(((m.metrics!.roc_auc || 0) * 100).toFixed(2)),
    }))

  const matrixTarget = models.find((m) => m.model_name === selectedMatrixModel)

  return (
    <div className="space-y-5">
      <PageHeader
        title="AI Model Analytics"
        subtitle="Verified holdout test performance, ROC/PR metrics, confusion matrices, SHAP importance, and domain-shift evaluation"
        actions={
          isAdmin && (
            <button onClick={handleRetrain} className="soc-btn-primary">
              <RefreshCw className="w-3.5 h-3.5" /> Retrain All Models
            </button>
          )
        }
      />

      {error && <ErrorBanner message={error} onDismiss={() => setError(null)} />}

      {metricsQ.data?.splits && (
        <div className="soc-card px-4 py-2.5 text-[12px] text-[#9CA3AF] flex flex-wrap gap-6 items-center justify-between">
          <div className="flex flex-wrap gap-6">
            <span>Dataset: <strong className="text-[#ECEEF2]">{metricsQ.data.dataset}</strong></span>
            <span>Train: <strong className="text-[#ECEEF2] font-mono">{metricsQ.data.splits.train_rows.toLocaleString()}</strong></span>
            <span>Validation: <strong className="text-[#ECEEF2] font-mono">{metricsQ.data.splits.val_rows.toLocaleString()}</strong></span>
            <span>Held-Out Test: <strong className="text-[#ECEEF2] font-mono">{metricsQ.data.splits.test_rows.toLocaleString()}</strong></span>
          </div>
          {metricsQ.data.drift_status && (
            <span className="text-[11px] font-mono text-[#2DD4BF]">
              Drift Monitor: {metricsQ.data.drift_status.status || 'STABLE'} ({metricsQ.data.drift_status.drift_warnings_count ?? 0} warnings)
            </span>
          )}
        </div>
      )}

      {/* 5 Model Status Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-5 gap-3.5">
        {models.map((m) => (
          <ModelStatusCard key={m.model_name} model={m} />
        ))}
      </div>

      {/* Sub-navigation Tabs */}
      <div className="flex flex-wrap gap-1 border-b border-[#232732]">
        {(
          [
            ['comparison', 'Model Comparison'],
            ['matrices', 'Confusion Matrices'],
            ['calibration', 'Calibration & Per-Class'],
            ['registry', 'Registry & Versions'],
            ['features', 'Feature Importance'],
            ['experiments', 'Cross-Day & Experiments'],
          ] as Array<[TabKey, string]>
        ).map(([key, label]) => (
          <button
            key={key}
            onClick={() => setActiveTab(key)}
            className={`px-4 py-2 text-[13px] font-medium border-b-2 transition-colors ${
              activeTab === key
                ? 'border-[#5E6AD2] text-[#ECEEF2]'
                : 'border-transparent text-[#9CA3AF] hover:text-[#ECEEF2]'
            }`}
          >
            {label}
          </button>
        ))}
      </div>

      {activeTab === 'comparison' && (
        <div className="space-y-4">
          <DataTable
            rows={models}
            rowKey={(m) => m.model_name}
            columns={[
              { key: 'name', header: 'Model', render: (m) => <span className="font-mono font-semibold">{m.model_name}</span> },
              { key: 'status', header: 'Status', render: (m) => <span className="text-[12px]">{m.status === 'TRAINED' ? 'Available' : 'Model not trained.'}</span> },
              { key: 'acc', header: 'Accuracy', render: (m) => <span className="font-mono">{m.metrics ? `${(m.metrics.accuracy * 100).toFixed(2)}%` : 'Not available'}</span> },
              { key: 'prec', header: 'Precision', render: (m) => <span className="font-mono">{m.metrics ? `${(m.metrics.precision * 100).toFixed(2)}%` : 'Not available'}</span> },
              { key: 'rec', header: 'Recall', render: (m) => <span className="font-mono">{m.metrics ? `${(m.metrics.recall * 100).toFixed(2)}%` : 'Not available'}</span> },
              { key: 'f1', header: 'F1-Score', render: (m) => <span className="font-mono">{m.metrics ? `${(m.metrics.f1_score * 100).toFixed(2)}%` : 'Not available'}</span> },
              { key: 'fpr', header: 'FPR', render: (m) => <span className="font-mono text-[#FCD34D]">{m.metrics ? `${(m.metrics.false_positive_rate * 100).toFixed(2)}%` : 'Not available'}</span> },
              { key: 'roc', header: 'ROC-AUC', render: (m) => <span className="font-mono text-[#2DD4BF]">{m.metrics?.roc_auc != null ? m.metrics.roc_auc.toFixed(4) : 'Not available'}</span> },
              { key: 'lat', header: 'Latency / Sample', render: (m) => <span className="font-mono">{m.inference_latency ? `${m.inference_latency.ms_per_sample.toFixed(4)} ms` : 'Not available'}</span> },
            ]}
          />

          {comparisonChartData.length > 0 && (
            <>
              <ChartContainer title="Model Benchmark Comparison (%)" subtitle="Accuracy, Weighted F1, and ROC-AUC on held-out test set">
                <div className="h-64 w-full">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={comparisonChartData} margin={{ top: 8, right: 12, left: -12, bottom: 0 }}>
                      <CartesianGrid strokeDasharray="3 3" stroke="#232732" vertical={false} />
                      <XAxis dataKey="name" stroke="#6B7280" tick={{ fontSize: 12, fill: '#9CA3AF' }} />
                      <YAxis domain={[70, 100]} stroke="#6B7280" tick={{ fontSize: 11, fill: '#6B7280' }} />
                      <Tooltip contentStyle={{ backgroundColor: '#1C2028', borderColor: '#2F3543', borderRadius: '6px', fontSize: 12, color: '#ECEEF2' }} />
                      <Legend wrapperStyle={{ fontSize: 11 }} />
                      <Bar dataKey="Accuracy" fill="#5E6AD2" radius={[3, 3, 0, 0]} />
                      <Bar dataKey="F1" fill="#2DD4BF" radius={[3, 3, 0, 0]} />
                      <Bar dataKey="ROC_AUC" fill="#34D399" radius={[3, 3, 0, 0]} name="ROC-AUC (×100)" />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              </ChartContainer>

              <ChartContainer title="ROC & Precision-Recall Operating Profile (%)" subtitle="Observed Recall, Precision, and False-Positive Rate across trained models">
                <div className="h-60 w-full">
                  <ResponsiveContainer width="100%" height="100%">
                    <LineChart
                      data={models
                        .filter((m) => m.metrics)
                        .map((m) => ({
                          name: m.model_name,
                          Recall: Number(((m.metrics?.recall ?? 0) * 100).toFixed(2)),
                          Precision: Number(((m.metrics?.precision ?? 0) * 100).toFixed(2)),
                          FPR: Number(((m.metrics?.false_positive_rate ?? 0) * 100).toFixed(2)),
                        }))}
                      margin={{ top: 8, right: 12, left: -12, bottom: 0 }}
                    >
                      <CartesianGrid strokeDasharray="3 3" stroke="#232732" vertical={false} />
                      <XAxis dataKey="name" stroke="#6B7280" tick={{ fontSize: 12, fill: '#9CA3AF' }} />
                      <YAxis domain={[0, 100]} stroke="#6B7280" tick={{ fontSize: 11, fill: '#6B7280' }} />
                      <Tooltip contentStyle={{ backgroundColor: '#1C2028', borderColor: '#2F3543', borderRadius: '6px', fontSize: 12, color: '#ECEEF2' }} />
                      <Legend wrapperStyle={{ fontSize: 11 }} />
                      <Line type="monotone" dataKey="Recall" stroke="#2DD4BF" strokeWidth={2} dot={{ r: 4 }} />
                      <Line type="monotone" dataKey="Precision" stroke="#5E6AD2" strokeWidth={2} dot={{ r: 4 }} />
                      <Line type="monotone" dataKey="FPR" stroke="#F43F5E" strokeWidth={2} dot={{ r: 4 }} name="FPR (%)" />
                    </LineChart>
                  </ResponsiveContainer>
                </div>
              </ChartContainer>
            </>
          )}
        </div>
      )}

      {activeTab === 'matrices' && (
        <div className="soc-card p-4 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <h2 className="text-[14px] font-semibold text-[#ECEEF2]">Confusion Matrix Inspector</h2>
            <select
              value={selectedMatrixModel}
              onChange={(e) => setSelectedMatrixModel(e.target.value)}
              className="soc-input py-1.5"
            >
              {models.map((m) => (
                <option key={m.model_name} value={m.model_name}>
                  {m.model_name}
                </option>
              ))}
            </select>
          </div>

          {matrixTarget?.confusion_matrix ? (
            <div className="overflow-x-auto">
              <table className="min-w-full text-[11px] font-mono border-collapse">
                <thead>
                  <tr>
                    <th className="p-2 text-left text-[#6B7280] border border-[#232732]">True \ Pred</th>
                    {matrixTarget.confusion_matrix.labels.map((lbl) => (
                      <th key={lbl} className="p-2 text-center text-[#9CA3AF] border border-[#232732]">
                        {lbl}
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {matrixTarget.confusion_matrix.matrix.map((row, rIdx) => (
                    <tr key={rIdx}>
                      <td className="p-2 text-[#ECEEF2] font-semibold border border-[#232732] bg-[#111318]">
                        {matrixTarget.confusion_matrix!.labels[rIdx]}
                      </td>
                      {row.map((val, cIdx) => (
                        <td
                          key={cIdx}
                          className={`p-2 text-center border border-[#232732] ${
                            rIdx === cIdx && val > 0
                              ? 'bg-[#34D399]/15 text-[#6EE7B7] font-semibold'
                              : val > 0
                              ? 'bg-[#F43F5E]/10 text-[#FDA4AF]'
                              : 'text-[#6B7280]'
                          }`}
                        >
                          {val}
                        </td>
                      ))}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <EmptyState title="Confusion Matrix Unavailable" message="Select a trained model to inspect its confusion matrix." />
          )}
        </div>
      )}

      {activeTab === 'calibration' && (
        <div className="space-y-4">
          <div className="soc-card p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <h2 className="text-[14px] font-semibold text-[#ECEEF2]">Per-Class Recall &amp; Calibration Metrics</h2>
              <select
                value={selectedMatrixModel}
                onChange={(e) => setSelectedMatrixModel(e.target.value)}
                className="soc-input py-1.5"
              >
                {models.map((m) => (
                  <option key={m.model_name} value={m.model_name}>
                    {m.model_name}
                  </option>
                ))}
              </select>
            </div>
            {matrixTarget?.metrics?.calibration ? (
              <div className="grid grid-cols-2 md:grid-cols-4 gap-3 text-[12px]">
                <div className="p-3 rounded bg-[#111318] border border-[#232732]">
                  <div className="text-[#6B7280]">ECE</div>
                  <div className="font-mono text-[#ECEEF2] font-semibold">{matrixTarget.metrics.calibration.ece}</div>
                </div>
                <div className="p-3 rounded bg-[#111318] border border-[#232732]">
                  <div className="text-[#6B7280]">Brier Score</div>
                  <div className="font-mono text-[#ECEEF2] font-semibold">{matrixTarget.metrics.calibration.brier_score}</div>
                </div>
              </div>
            ) : (
              <p className="text-[12px] text-[#9CA3AF]">
                Calibration metrics (ECE &amp; Brier score) are generated on calibrated evaluation runs.
              </p>
            )}
            {matrixTarget?.metrics?.per_class ? (
              <DataTable
                compact
                rows={Object.entries(matrixTarget.metrics.per_class)
                  .filter(([k]) => !['accuracy', 'macro avg', 'weighted avg'].includes(k))
                  .map(([cls, vals]) => ({
                    class_name: cls,
                    precision: vals.precision ?? 0,
                    recall: vals.recall ?? 0,
                    f1: vals['f1-score'] ?? 0,
                    support: vals.support ?? 0,
                  }))}
                rowKey={(r) => r.class_name}
                columns={[
                  { key: 'cls', header: 'Attack Class', render: (r) => <span className="font-mono text-[12px]">{r.class_name}</span> },
                  { key: 'prec', header: 'Precision', render: (r) => <span className="font-mono">{(r.precision * 100).toFixed(2)}%</span> },
                  { key: 'rec', header: 'Recall', render: (r) => <span className="font-mono text-[#2DD4BF]">{(r.recall * 100).toFixed(2)}%</span> },
                  { key: 'f1', header: 'F1', render: (r) => <span className="font-mono">{(r.f1 * 100).toFixed(2)}%</span> },
                  { key: 'sup', header: 'Support', render: (r) => <span className="font-mono">{r.support}</span> },
                ]}
              />
            ) : (
              <EmptyState title="Per-Class Breakdown Unavailable" message="Select a supervised model with per-class metrics." />
            )}
          </div>
        </div>
      )}

      {activeTab === 'registry' && (
        <div className="space-y-4">
          <div className="soc-card p-4 space-y-2 text-[12px]">
            <div className="flex items-center justify-between">
              <h2 className="text-[14px] font-semibold text-[#ECEEF2]">Training Job &amp; Drift Response Status</h2>
              <span className="font-mono text-[#2DD4BF]">
                Job: {retrainStatusQ.data?.status || 'IDLE'} ({retrainStatusQ.data?.progress_pct ?? 0}%)
              </span>
            </div>
            {retrainStatusQ.data?.error && (
              <div className="text-[#FDA4AF] bg-[#F43F5E]/10 border border-[#F43F5E]/30 px-3 py-2 rounded">
                {retrainStatusQ.data.error}
              </div>
            )}
            {(retrainStatusQ.data?.logs || []).length > 0 && (
              <div className="bg-[#0B0C0F] border border-[#232732] rounded p-2.5 font-mono text-[11px] text-[#9CA3AF] space-y-0.5">
                {(retrainStatusQ.data?.logs || []).map((line, idx) => (
                  <div key={idx}>{line}</div>
                ))}
              </div>
            )}
          </div>

          <div className="soc-card p-4 space-y-3">
            <h2 className="text-[14px] font-semibold text-[#ECEEF2]">Model Registry &amp; Version History</h2>
            {(metricsQ.data?.versions || []).length > 0 ? (
              <DataTable
                compact
                rows={metricsQ.data?.versions || []}
                rowKey={(v) => v.id}
                columns={[
                  { key: 'name', header: 'Model', render: (v) => <span className="font-mono font-semibold">{v.model_name}</span> },
                  { key: 'ver', header: 'Version', render: (v) => <span className="font-mono">{v.version_tag}</span> },
                  { key: 'ds', header: 'Dataset', render: (v) => <span className="text-[12px]">{v.dataset_name}</span> },
                  { key: 'hash', header: 'Artifact SHA-256', render: (v) => <span className="font-mono text-[11px] text-[#9CA3AF]">{v.artifact_hash ? `${v.artifact_hash.slice(0, 12)}...` : 'N/A'}</span> },
                  { key: 'st', header: 'Status', render: (v) => <span className="font-mono text-[11px]">{v.deployment_status || (v.is_active ? 'ACTIVE' : v.status)}</span> },
                {
                  key: 'act',
                  header: 'Actions',
                  render: (v) =>
                    isAdmin ? (
                      <div className="flex gap-2">
                        {!v.is_active && (
                          <button
                            onClick={() => handleApproveVersion(v.model_name, v.id)}
                            className="px-2 py-1 rounded bg-[#2DD4BF]/15 text-[#2DD4BF] text-[11px]"
                          >
                            Approve
                          </button>
                        )}
                        {v.is_active && (
                          <button
                            onClick={() => handleRollbackModel(v.model_name)}
                            className="px-2 py-1 rounded bg-[#FBBF24]/15 text-[#FCD34D] text-[11px]"
                          >
                            Rollback
                          </button>
                        )}
                      </div>
                    ) : (
                      <span className="text-[11px] text-[#6B7280]">Read-only</span>
                    ),
                },
              ]}
            />
          ) : (
            <EmptyState title="No Model Versions Recorded" message="Model versions appear after syncing or training." />
          )}
          </div>
        </div>
      )}

      {activeTab === 'features' && (
        <ChartContainer title="Global SHAP Feature Importance (Top 15)" subtitle="Mean absolute SHAP values across CIC-IDS2017 test samples">
          {metricsQ.data?.global_shap_importance && metricsQ.data.global_shap_importance.length > 0 ? (
            <DistributionBarChart
              data={metricsQ.data.global_shap_importance.map((x) => ({
                name: x.feature,
                value: Number(x.mean_abs_shap.toFixed(4)),
              }))}
              color="#2DD4BF"
              heightClass="h-80"
            />
          ) : (
            <EmptyState title="No SHAP Importance Data" message="Global feature importance is generated from evaluated model artifacts." />
          )}
        </ChartContainer>
      )}

      {activeTab === 'experiments' && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <div className="soc-card p-4 space-y-3 text-[12px]">
            <h2 className="text-[14px] font-semibold text-[#ECEEF2]">Cross-Day Domain-Shift Evaluation</h2>
            {metricsQ.data?.cross_day_evaluation ? (
              <div className="space-y-2 text-[#9CA3AF]">
                <div>Train Days: Mon–Wed ({metricsQ.data.cross_day_evaluation.train_samples.toLocaleString()} samples)</div>
                <div>Unseen Test Days: Thu–Fri ({metricsQ.data.cross_day_evaluation.test_samples.toLocaleString()} samples)</div>
                <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 pt-2">
                  <div className="bg-[#111318] p-2.5 rounded-md border border-[#232732]">
                    <div className="text-[#6B7280]">Accuracy</div>
                    <div className="font-mono font-semibold text-[#ECEEF2]">{(metricsQ.data.cross_day_evaluation.metrics.accuracy * 100).toFixed(2)}%</div>
                  </div>
                  <div className="bg-[#111318] p-2.5 rounded-md border border-[#232732]">
                    <div className="text-[#6B7280]">FPR</div>
                    <div className="font-mono font-semibold text-[#34D399]">{(metricsQ.data.cross_day_evaluation.metrics.false_positive_rate * 100).toFixed(2)}%</div>
                  </div>
                  <div className="bg-[#111318] p-2.5 rounded-md border border-[#232732]">
                    <div className="text-[#6B7280]">ROC-AUC</div>
                    <div className="font-mono font-semibold text-[#2DD4BF]">{metricsQ.data.cross_day_evaluation.metrics.roc_auc.toFixed(4)}</div>
                  </div>
                  <div className="bg-[#111318] p-2.5 rounded-md border border-[#232732]">
                    <div className="text-[#6B7280]">FNR (Unseen Attacks)</div>
                    <div className="font-mono font-semibold text-[#FCD34D]">{(metricsQ.data.cross_day_evaluation.metrics.false_negative_rate * 100).toFixed(2)}%</div>
                  </div>
                </div>
              </div>
            ) : (
              <EmptyState title="Not Evaluated" message="Cross-day evaluation has not been executed yet." />
            )}
          </div>

          <div className="soc-card p-4 space-y-3 text-[12px]">
            <h2 className="text-[14px] font-semibold text-[#ECEEF2]">Cross-Dataset Generalization Status</h2>
            <div className="space-y-2">
              {Object.entries(metricsQ.data?.cross_dataset_evaluation?.targets || {}).map(([ds, info]) => (
                <div key={ds} className="flex items-center justify-between px-3 py-2 rounded-md bg-[#111318] border border-[#232732]">
                  <span className="font-mono text-[#ECEEF2]">{ds}</span>
                  <span className="text-[#9CA3AF]">{info.reason || info.status}</span>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
