export type UserRole = 'SUPER_ADMIN' | 'SECURITY_ADMIN' | 'SECURITY_ANALYST' | 'VIEWER'
export type SeverityLevel = 'INFORMATIONAL' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL'

export interface User {
  id: number
  username: string
  email: string
  full_name: string
  role: UserRole
  is_active: boolean
  is_verified?: boolean
  created_at: string
  last_login_at?: string | null
  locked_until?: string | null
}

export interface AuthResponse {
  access_token: string
  refresh_token: string
  token_type: string
  expires_in: number
  session_id?: string
  user: User
}

export interface UserSessionItem {
  session_id: string
  ip_address?: string | null
  user_agent?: string | null
  is_revoked: boolean
  is_current: boolean
  created_at?: string | null
  last_activity_at?: string | null
  expires_at?: string | null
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
  feature_value?: number | string | null
  direction: 'increases_risk' | 'decreases_risk'
}

export interface DetectionExplanation {
  summary: string
  reasons: string[]
  top_features: ShapFeatureItem[]
  uncertainty?: number
  confidence?: number
  explanation_method?: string
  limitations?: string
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

export interface DigitalEvidenceItem {
  id: number
  evidence_type: string
  title: string
  sha256_hash: string
  collected_by_username: string
  created_at: string
  content_json?: Record<string, unknown> | null
}

export interface IncidentItem {
  id: number
  incident_code: string
  title: string
  summary: string
  severity: SeverityLevel
  status: string
  version?: number
  resolution_reason?: string | null
  primary_source_ip: string
  affected_assets?: string[]
  alert_count: number
  max_risk_score: number
  assigned_to_id?: number | null
  resolution_summary?: string | null
  evidence?: DigitalEvidenceItem[]
  timeline?: Array<{ timestamp: string; actor: string; event: string }>
  alerts?: AlertItem[]
  notes?: Array<{ id: number; author_username: string; note: string; created_at: string }>
  detection_evidence?: Array<{
    id: number
    source_ip: string
    destination_ip: string
    destination_port: number
    protocol: string
    detection_category: string
    attack_category: string
    confidence: number
    risk_score: number
    severity: string
  }>
  shap_explanation?: DetectionExplanation | null
  mitre_mappings?: MitreMappingItem[]
  ip_reputation?: Array<{
    ip_address: string
    scope: string
    provider: string
    is_malicious?: boolean | null
    reputation_score?: number | null
    country?: string | null
    isp?: string | null
  }>
  related_flows?: Array<{
    id: number
    source_ip: string
    destination_ip: string
    source_port: number
    destination_port: number
    protocol: string
    packet_count: number
    total_bytes: number
  }>
  behavioural_anomalies?: {
    source_ip: string
    connection_frequency: number
    deviation_flags: string[]
  } | null
  related_campaigns?: Array<{
    campaign_id: string
    pattern: string
    title: string
    campaign_risk_score: number
  }>
  created_at?: string | null
  updated_at?: string | null
}

export interface NetworkInterfaceInfo {
  name: string
  description?: string
  ipv4?: string | null
  ipv6?: string | null
  mac?: string | null
  ipv4_supported?: boolean
  ipv6_supported?: boolean
  is_up: boolean
  status?: string
  speed_mbps: number
  is_loopback: boolean
  scapy_available: boolean
  capture_permissions?: string
  capture_available?: boolean
  capture_unavailable_reason?: string | null
}

export interface MonitoringStatus {
  status: string
  mode: string
  data_source?: 'LIVE_CAPTURE' | 'PCAP_REPLAY' | 'SYNTHETIC_DEMO' | 'NONE'
  is_synthetic_sample: boolean
  interface?: string | null
  bpf_filter?: string | null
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
  queue_utilization_pct?: number
  packets_per_second?: number
  bytes_per_second?: number
  evicted_flows?: number
  last_error?: string | null
  replay?: {
    filename?: string | null
    total_packets: number
    processed_packets: number
    progress_pct: number
    speed_multiplier: number
  }
  capture_health?: CaptureHealthInfo
}

export interface ActiveFlowItem {
  source_ip: string
  destination_ip: string
  source_port: number
  destination_port: number
  protocol: string
  packet_count: number
  total_bytes: number
  duration_us: number
  retransmissions: number
  out_of_order: number
  fragments: number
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
  calibration?: {
    ece: number
    brier_score: number
    reliability_diagram: Array<{
      bin_lower: number
      bin_upper: number
      avg_confidence: number
      empirical_accuracy: number
      count: number
    }>
  } | null
  support: number
  per_class?: Record<string, Record<string, number>>
}

export interface ModelStatusItem {
  model_name: string
  active_version?: string | null
  feature_schema_version?: string | null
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
  expiring_soon?: boolean
  created_at?: string | null
  unblocked_at?: string | null
}

export interface PreventionRequestItem {
  id: number
  target_ip: string
  incident_id?: number | null
  detection_evidence?: Record<string, unknown>
  threat_severity: string
  model_confidence: number
  proposed_action: string
  reason: string
  duration_minutes: number
  expires_at?: string | null
  status: string
  requested_by_username: string
  approved_by_username?: string | null
  rejected_reason?: string | null
  verified: boolean
  created_at?: string | null
  executed_at?: string | null
}

export interface PreventionHistoryEventItem {
  id: number
  ip_address: string
  action: string
  reason: string
  adapter: string
  ips_mode: string
  simulated: boolean
  outcome: string
  verified: boolean
  created_at?: string | null
}

export interface ReportItem {
  filename: string
  format: string
  size_bytes: number
  created_at: string
  download_url: string
}
