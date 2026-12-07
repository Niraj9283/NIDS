# SentinelX System Architecture

## 1. End-to-End Packet-to-Flow-to-Prevention Pipeline

```text
[Network Interface / Offline CSV]
        │
        ▼
[network_monitor/packet_capture.py]   (Scapy AsyncSniffer, Start/Stop/Pause/Resume, bounded Queue)
        │
        ▼
[network_monitor/flow_extractor.py]   (5-tuple bidirectional aggregation, 77 CICFlowMeter features, timeouts)
        │
        ▼
[ai_engine/preprocessing/pipeline.py] (Schema validation, train-fitted VarianceThreshold + SafeFlowScaler)
        │
        ▼
[ai_engine/hybrid_detection.py]       (XGBoost + FT-Transformer + LSTM + Autoencoder + Isolation Forest)
        │
        ├──► [ai_engine/risk_scoring.py]         (Weighted confidence + anomaly + rules + behavioural repeat)
        ├──► [ai_engine/explainability/]         (SHAP TreeExplainer + MITRE ATT&CK evidence mapper)
        ├──► [ai_engine/drift_detection.py]      (ADWIN-style + distribution shift warnings)
        │
        ▼
[backend/app/services/]
   ├── alert_service.py      (Alert deduplication/correlation, NEW -> INVESTIGATING -> RESOLVED)
   ├── incident_service.py   (Incident creation, timeline, notes, containment, closure)
   ├── threat_intelligence.py (AbuseIPDB / VirusTotal with private-IP privacy guardrail)
   └── report_service.py     (Real DB-backed PDF, CSV, and JSON exports)
        │
        ▼
[prevention/ip_blocker.py]            (DETECTION_ONLY default; safeguarded Simulated/Windows/Linux adapters)
```

## 2. Database Architecture (20 Entities)
1. `users`
2. `monitoring_sessions`
3. `network_flows`
4. `intrusion_logs`
5. `alerts`
6. `incidents`
7. `incident_notes`
8. `blocked_ips`
9. `model_predictions`
10. `model_metrics`
11. `model_versions`
12. `datasets`
13. `dataset_profiles`
14. `security_rules`
15. `system_logs`
16. `threat_intelligence_records`
17. `prevention_history`
18. `behaviour_baselines`
19. `drift_events`
20. `audit_logs`

## 3. Hardware Optimization Target
Designed for Intel Core i5-12450HX, 16 GB RAM, optional NVIDIA RTX 4050 6 GB GPU (with automatic CPU fallback): chunked CSV streaming, `float32` tensors, bounded packet queues (`10,000`), flow table eviction limits, and paginated queries.
