# SentinelX Implementation Plan (Expanded Architecture)

## Reuse Summary
- **Reused & Preserved**: `network_monitor/` (packet capture, 77-feature flow extractor, live monitor), `ai_engine/preprocessing/` & 4 trained CIC-IDS2017 models (`xgboost`, `ft_transformer`, `lstm`, `autoencoder`), `prevention/` firewall adapters & safeguards, `backend/app/` FastAPI core, JWT/bcrypt auth, and 12 React pages.
- **Compatibility Preserved**: Windows Smart App Control workarounds (`torch==2.6.0+cpu`, pure-Python `sqlalchemy==2.0.38`, `pandas==2.3.3`, `pg8000`, `python -m uvicorn`).

## Phased Upgrade Execution
1. **Phase 2 Upgrade (Packet-to-Flow Pipeline & Health)**: Add `network_monitor/capture_health.py`, flow table memory limits, pause/resume controls, and `PIPELINE_VALIDATION.md`.
2. **Phase 3–6 AI & Analytics Expansion**:
   - Add **Isolation Forest** (`ai_engine/models/isolation_forest/`, `train_isolation_forest.py`), train & evaluate against Autoencoder on the exact same CIC-IDS2017 split.
   - Add **ADWIN / Concept Drift & Behaviour Window Analysis** (`ai_engine/drift_detection.py`).
   - Add **Central Hybrid Detection & Risk Scoring** (`ai_engine/hybrid_detection.py`, `ai_engine/risk_scoring.py`) supporting `BENIGN`, `KNOWN_ATTACK`, `SUSPICIOUS_UNKNOWN`, `INSUFFICIENT_DATA`, `MODEL_UNAVAILABLE`.
   - Add **MITRE ATT&CK Evidence Mapper** (`ai_engine/explainability/mitre_mapper.py`).
3. **Phase 7–8 Backend, DB (20 Entities), & Prevention**:
   - Expand `models.py` & `init.sql` + Alembic migration `0002` with `IncidentNote`, `DatasetRecord`, `DatasetProfileRecord`, `PreventionHistoryRecord`, `BehaviourBaseline`, `DriftEvent`, `AuditLog`.
   - Add routes: `datasets.py`, `behaviour.py`, `threat_intelligence.py`, `system.py`, `monitoring_service.py`, `incident_service.py`, plus MITRE & Unknown Threats endpoints.
4. **Phase 9 Frontend (15-Section SOC Sidebar)**:
   - Add `UnknownThreats.tsx`, `BehaviourAnalysis.tsx`, `MitreAttack.tsx`, `IncidentManagement.tsx`, `DatasetIntelligence.tsx`, `SystemHealth.tsx`, and wire all 15 routes.
5. **Phase 10 Verification & Docs**:
   - Expand test suite (`test_flow_extraction.py`, `test_incidents.py`, `test_websocket.py`, plus Isolation Forest, drift, MITRE, behaviour, and system health tests).
   - Run full pytest + Vitest + Vite build, update `DEVELOPMENT_STATUS.md`, `PIPELINE_VALIDATION.md`, `MODEL_EVALUATION.md`, `DATASET_AUDIT.md`, `README.md`, and restart live servers.
