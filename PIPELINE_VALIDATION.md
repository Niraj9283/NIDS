# SentinelX Packet-to-Flow-to-Model Pipeline Validation

Date: 2026-12-07

## 1. End-to-End Pipeline Architecture Validated

```text
Network Interface -> Scapy AsyncSniffer -> Bounded Queue (10,000) -> FlowExtractor (5-tuple, 77 features)
  -> SentinelXPreprocessingPipeline (69 train-selected features) -> HybridDetectionEngine (5 models)
  -> Risk Scoring + SHAP + MITRE ATT&CK -> IntrusionLog + Alert + Incident -> WebSocket + IPS
```

## 2. Stage-by-Stage Verification

| Stage | Module | Verification Method | Observed Result |
|---|---|---|---|
| **Interface Discovery** | `network_monitor/packet_capture.py` | `test_discover_interfaces_returns_list` | Enumerates host NICs with IPv4, MAC, up/down, loopback flags |
| **Packet Parsing & Validation** | `network_monitor/packet_capture.py` | `test_scapy_packet_parsing_and_malformed_handling` | Parses IP/TCP/UDP flags & windows; drops malformed/non-IP frames safely |
| **Flow Aggregation & Limits** | `network_monitor/flow_extractor.py` | `test_flow_extractor_produces_exact_77_features`, `test_bidirectional_flow_table_eviction_and_timeout` | Exact 77 `CIC_FLOW_FEATURES` emitted; FIN/RST closure, timeout flush, and `max_active_flows` eviction verified |
| **Capture Health** | `network_monitor/capture_health.py` | `test_capture_health_monitor_states` | Reports `IDLE`, `HEALTHY`, `DEGRADED`, `PAUSED`, `ERROR` with queue utilization & packet loss % |
| **Preprocessing Consistency** | `ai_engine/preprocessing/pipeline.py` | `test_pipeline_no_data_leakage_and_constant_drop` | Uses saved `preprocessing_pipeline.joblib`; zero test-data leakage |
| **5-Model Hybrid Inference** | `ai_engine/hybrid_detection.py` | `test_full_trained_pipeline_workflow` | Loads XGBoost, FT-Transformer, LSTM, Autoencoder, Isolation Forest; produces risk score, SHAP, MITRE |
| **Alerts & Incidents** | `backend/app/services/alert_service.py`, `incident_service.py` | `test_incident_lifecycle_and_new_routes` | Persists `IntrusionLog`, correlates `Alert` -> `Incident`, notes, timeline, closure |
| **WebSockets & Controls** | `backend/app/routes/monitoring.py`, `main.py` | `test_all_three_websocket_channels_and_monitoring_pause_resume` | `/ws/monitoring`, `/ws/alerts`, `/ws/dashboard` + Start/Pause/Resume/Stop verified |

## 3. Environment Notes for Live Capture
- On this Windows host without Npcap + Administrator elevation, live NIC sniffing raises a clear `PermissionError` explaining Npcap installation. All packet parsing, flow extraction, timeout/eviction, and worker lifecycle behaviors were validated with crafted Scapy packets and Development Sample Replay Mode (`is_synthetic_sample=true`).
