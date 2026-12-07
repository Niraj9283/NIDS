export type UserRole = 'ADMIN' | 'SECURITY_ANALYST' | 'VIEWER'
export type SeverityLevel = 'INFORMATIONAL' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL'

export interface User {
  id: number
  username: string
  email: string
  full_name: string
  role: UserRole
  is_active: boolean
  created_at: string
  last_login_at?: string | null
}

export interface AuthResponse {
  access_token: string
  refresh_token: string
  token_type: string
  expires_in: number
  user: User
}

export interface CaptureHealthInfo {
  health: 'IDLE' | 'HEALTHY' | 'DEGRADED' | 'PAUSED' | 'ERROR'
  worker_status: string
  mode: string
  queue_depth: number
  max_queue_size: number
  queue_utilization_pct: number
  packets_captured: number
  packets_dropped_overflow: number
  malformed_packets: number
  packet_loss_pct: number
  packets_per_second: number
  active_flows: number
  max_active_flows: number
  last_error?: string | null
}

export interface DashboardOverview {
  total_network_flows: number
  total_packets_captured: number
  detected_intrusions: number
  suspicious_connections: number
  unknown_threats: number
  critical_alerts: number
  high_alerts: number
  total_alerts: number
  open_alerts: number
  active_incidents: number
  active_blocked_ips: number
  monitoring_status: string
  monitoring_mode: string
  is_synthetic_sample_active: boolean
  active_interface?: string | null
  capture_health?: CaptureHealthInfo
  models_loaded?: Record<string, boolean>
}

export interface ShapFeatureItem {
  feature: string
  shap_value: number
  scaled_value: number
  direction: 'increases_risk' | 'decreases_risk'
}

export interface DetectionExplanation {
  summary: string
  reasons: string[]
  top_features: ShapFeatureItem[]
  uncertainty?: number
}

export interface MitreMappingItem {
  technique_id: string
  technique_name: string
  tactic: string
  confidence_strength: string
  evidence_type: string
  reason: string
  reference: string
}

export interface DetectionRecord {
  id?: number
  flow_id?: number
  source_ip: string
  destination_ip: string
  protocol: string
  destination_port: number
  detection_category?: string
  prediction: string
  attack_category: string
  confidence: number
  uncertainty?: number
  anomaly_score: number
  isolation_forest_score?: number
  risk_score: number
  severity: SeverityLevel
  recommended_action: string
  is_synthetic_sample: boolean
  explanation?: DetectionExplanation
  model_breakdown?: Record<string, Record<string, unknown>>
  mitre_mappings?: MitreMappingItem[]
  detected_at?: string | null
}

export interface AlertItem {
  id: number
  intrusion_log_id?: number | null
  incident_id?: number | null
  title: string
  description: string
  severity: SeverityLevel
  status: string
  source_ip: string
  destination_ip: string
  attack_category: string
  risk_score: number
  is_synthetic_sample: boolean
  resolution_notes?: string | null
  created_at?: string | null
  resolved_at?: string | null
}

export interface IncidentItem {
  id: number
  incident_code: string
  title: string
  summary: string
  severity: SeverityLevel
  status: string
  primary_source_ip: string
  affected_assets?: string[]
  alert_count: number
  max_risk_score: number
  assigned_to_id?: number | null
  resolution_summary?: string | null
  timeline?: Array<{ timestamp: string; actor: string; event: string }>
  alerts?: AlertItem[]
  notes?: Array<{ id: number; author_username: string; note: string; created_at: string }>
  created_at?: string | null
  updated_at?: string | null
}

export interface NetworkInterfaceInfo {
  name: string
  ipv4?: string | null
  mac?: string | null
  is_up: boolean
  speed_mbps: number
  is_loopback: boolean
  scapy_available: boolean
}

export interface MonitoringStatus {
  status: string
  mode: string
  is_synthetic_sample: boolean
  interface?: string | null
  uptime_seconds: number
  total_packets: number
  total_bytes: number
  incoming_bytes: number
  outgoing_bytes: number
  active_flows: number
  flows_completed: number
  protocol_distribution: Record<string, number>
  packets_dropped_overflow: number
  malformed_packets: number
  evicted_flows?: number
  last_error?: string | null
  capture_health?: CaptureHealthInfo
}

export interface NetworkFlowItem {
  id: number
  session_id?: number | null
  source_ip: string
  destination_ip: string
  source_port: number
  destination_port: number
  protocol: string
  packet_count: number
  total_bytes: number
  duration_us: number
  is_synthetic_sample: boolean
  captured_at?: string | null
}

export interface ModelMetricSummary {
  accuracy: number
  precision: number
  recall: number
  f1_score: number
  macro_f1?: number
  false_positive_rate: number
  false_negative_rate: number
  roc_auc?: number | null
  pr_auc?: number | null
  support: number
  per_class?: Record<string, Record<string, number>>
}

export interface ModelStatusItem {
  model_name: string
  status: 'TRAINED' | 'NOT_TRAINED'
  message?: string | null
  metrics?: ModelMetricSummary | null
  confusion_matrix?: { labels: string[]; matrix: number[][] } | null
  inference_latency?: { total_ms: number; ms_per_sample: number; samples_tested: number } | null
  details?: Record<string, unknown> | null
}

export interface BlockedIPItem {
  id: number
  ip_address: string
  reason: string
  block_status: string
  firewall_adapter: string
  ips_mode: string
  expires_at?: string | null
  created_at?: string | null
  unblocked_at?: string | null
}

export interface ReportItem {
  filename: string
  format: string
  size_bytes: number
  created_at: string
  download_url: string
}
