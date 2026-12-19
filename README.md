# SentinelX — AI-Powered Network Intrusion Detection and Prevention System

SentinelX is a full-stack cybersecurity research and Security Operations Center (SOC) monitoring platform combining multi-model AI threat detection (XGBoost, FT-Transformer, LSTM, and Autoencoder), SHAP explainability, Scapy-based packet capture and bidirectional flow extraction, safeguarded intrusion prevention (IPS), threat intelligence enrichment, and downloadable PDF/CSV reporting.

---

## 1. Project Objectives

- Capture live network traffic and aggregate packets into bidirectional flow records.
- Transform raw network flows into leakage-free machine learning features.
- Classify known intrusion categories and detect anomalous traffic deviations.
- Combine predictions from supervised classifiers and unsupervised anomaly detection into calibrated risk scores and severities.
- Explain every suspicious detection using SHAP feature attributions and human-readable security reasoning.
- Generate real-time SOC alerts, correlate incidents, and publish live WebSocket updates.
- Provide safeguarded, operator-approved Intrusion Prevention System (IPS) controls.
- Enforce JWT authentication and role-based access control (`ADMIN`, `SECURITY_ANALYST`, `VIEWER`).

---

## 2. Core Features

- **Multi-Model Hybrid AI Engine**: XGBoost, PyTorch FT-Transformer (Feature Tokenizer + Multi-Head Self-Attention), sequential LSTM, and benign-trained Autoencoder with validation-calibrated anomaly thresholding.
- **Explainable AI**: Local and global SHAP feature contribution analysis paired with security rule triggers.
- **Dataset Integration & Leakage Prevention**: Dedicated adapters for CIC-IDS2017, CSE-CIC-IDS2018, UNSW-NB15, and NSL-KDD, canonical cross-dataset feature mapping (without fabricating missing features), chunked ingestion, deduplication before splitting, and training-only scaling/selection.
- **Real-Time Network Monitoring**: Scapy packet capture in isolated background threads, 77-feature CICFlowMeter-compatible flow aggregation, and WebSocket event streaming (`/ws/monitoring`, `/ws/alerts`, `/ws/dashboard`).
- **Safeguarded IPS**: Default `DETECTION_ONLY` mode; loopback and management IP self-lockout protection; explicit confirmation requirements; simulated, Windows (`netsh`), and Linux (`ufw`) firewall adapters.
- **SOC Dashboard**: React + TypeScript + Tailwind CSS dark enterprise UI with Recharts visualizations, live stream, CSV batch upload analyzer, searchable logs, model analytics, IPS controls, and PDF/CSV reports.

---

## 3. System Architecture

```text
Network Interface / CSV Upload
        │
        ▼
[network_monitor] Scapy PacketCaptureEngine -> FlowExtractor (77 features)
        │
        ▼
[ai_engine] SentinelXPreprocessingPipeline (train-fitted selector + RobustScaler)
        ├── XGBoost (multiclass + TreeExplainer SHAP)
        ├── FT-Transformer (PyTorch feature tokenizer + multi-head self-attention)
        ├── LSTM (ordered sequence classifier)
        └── Autoencoder (benign-trained MSE anomaly detector)
        │
        ▼
[backend/app/services] HybridDetectionService -> Risk Scoring -> Alert/Incident Correlation
        ├── PostgreSQL / SQLAlchemy (13 normalized tables)
        ├── WebSocket Manager (/ws/monitoring, /ws/alerts, /ws/dashboard)
        ├── Threat Intelligence (AbuseIPDB / VirusTotal with private-IP guardrails)
        └── ReportLab PDF & CSV Exporter
        │
        ▼
[frontend] React + Vite + TypeScript SOC Dashboard
```

---

## 4. Technology Stack

- **Backend**: Python 3.10+ (verified on 3.13.9), FastAPI, Uvicorn, Pydantic v2, SQLAlchemy 2.0, Alembic, PostgreSQL (`psycopg` / `pg8000`), Redis, PyJWT, Bcrypt, WebSockets
- **AI / ML / DL**: Scikit-learn, XGBoost, PyTorch (FT-Transformer, LSTM, Autoencoder), SHAP, Pandas, NumPy, Joblib
- **Network Monitoring**: Scapy, psutil (Tshark/PyShark optional)
- **Frontend**: React 18, TypeScript, Vite, Tailwind CSS, Recharts, Lucide React, Axios, React Router v7, TanStack React Query
- **DevOps & Testing**: Docker, Docker Compose, PostgreSQL 16, Redis 7, Pytest, Vitest

---

## 5. Project Directory Structure

```text
D:\NIDS\ (SentinelX)
├── backend/app/           FastAPI routes, services, ORM models, middleware, WebSockets
├── frontend/              React + TypeScript + Vite SOC dashboard
├── ai_engine/             Adapters, preprocessing, 4 AI models, training, evaluation, SHAP
├── network_monitor/       Packet capture, flow extraction, live monitor controller
├── prevention/            Abstract firewall adapters, IP blocker, security rules
├── database/              SQL init script and Alembic migrations
├── datasets/              raw/, processed/, and synthetic samples/
├── saved_models/          Trained model artifacts, preprocessing pipeline, eval JSON
├── reports/               Generated PDF and CSV security reports
├── tests/                 Pytest suite (auth, API, preprocessing, detection, monitor, IPS)
├── docker-compose.yml
├── Dockerfile
├── .env.example
└── requirements.txt
```

---

## 6. Dataset Download & Preparation

Supported public datasets:
1. **CIC-IDS2017**: https://www.unb.ca/cic/datasets/ids-2017.html (placed in `MachineLearningCVE/` or `datasets/raw/CIC-IDS2017/`)
2. **CSE-CIC-IDS2018**: https://www.unb.ca/cic/datasets/ids-2018.html (`datasets/raw/CSE-CIC-IDS2018/`)
3. **UNSW-NB15**: https://research.unsw.edu.au/projects/unsw-nb15-dataset (`datasets/raw/UNSW-NB15/`)
4. **NSL-KDD**: https://www.unb.ca/cic/datasets/nsl.html (`datasets/raw/NSL-KDD/`)

Raw files are never modified. Run the dataset profiling, preprocessing, training, and evaluation pipeline:

```powershell
# Profile datasets, build deduplicated processed dataset, train all 4 models, and evaluate
.\.venv\Scripts\python.exe -m ai_engine.training.train_all --dataset CIC-IDS2017 --max-rows 180000 --epochs 10
```

---

## 7. Local Installation & Startup

### Backend Setup

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
copy .env.example .env
# Edit .env with your SECRET_KEY and DATABASE_URL
```

Run database migrations (or let FastAPI auto-create tables on startup):

```powershell
.\.venv\Scripts\python.exe -m alembic upgrade head
```

Start the FastAPI backend:

```powershell
.\.venv\Scripts\python.exe -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000 --reload
```

### Frontend Setup

```powershell
cd frontend
npm install
npm run dev
```

Open `http://localhost:5173`. In a fresh database, the first user registered via `/register` is assigned `ADMIN`; subsequent registrations receive `VIEWER`.

---

## 8. Real-Time Network Monitoring Setup

Live packet capture uses Scapy and **never starts automatically** without explicit administrator action in the UI or `POST /api/monitoring/start`.

- **Windows**: Install **Npcap** (https://npcap.com/) with WinPcap API-compatible mode enabled, and launch the backend terminal as **Administrator** for live NIC sniffing.
- **Linux**: Grant raw socket capabilities to the Python binary or run with `sudo`:
  ```bash
  sudo setcap cap_net_raw,cap_net_admin=eip $(readlink -f .venv/bin/python)
  ```
- **Development Sample Replay Mode**: If Npcap or elevated privileges are unavailable, operators can toggle **Development Sample Replay Mode** in Live Monitoring; all resulting events are explicitly tagged `is_synthetic_sample=true`.

---

## 9. Docker Deployment

```bash
cp .env.example .env
# Set strong POSTGRES_PASSWORD and SECRET_KEY in .env
docker compose up --build -d
```

- Frontend: `http://localhost:5173`
- Backend API Docs: `http://localhost:8000/docs`
- Health Check: `http://localhost:8000/api/health`

**Packet Capture in Docker**: `docker-compose.yml` does **not** enable `privileged: true`. For authorized Linux host NIC capture inside Docker, uncomment `network_mode: host` and `cap_add: [NET_RAW, NET_ADMIN]` in `docker-compose.yml`.

---

## 10. Running Tests

```powershell
# Backend, AI Engine, Network Monitor, and IPS tests
.\.venv\Scripts\python.exe -m pytest -v

# Frontend tests and production build
cd frontend
npm test
npm run build
```

---

## 11. Key API Endpoints

| Domain | Endpoints |
|---|---|
| Auth & RBAC | `POST /api/auth/register`, `POST /api/auth/login`, `POST /api/auth/logout`, `GET /api/auth/me`, `POST /api/auth/refresh`, `GET /api/auth/users`, `PATCH /api/auth/users/{id}` |
| Dashboard | `GET /api/dashboard/overview`, `GET /api/dashboard/traffic`, `GET /api/dashboard/threat-distribution` |
| Monitoring | `GET /api/monitoring/interfaces`, `POST /api/monitoring/start`, `POST /api/monitoring/stop`, `GET /api/monitoring/status` |
| Detection | `POST /api/detection/predict`, `POST /api/detection/upload`, `GET /api/detection/history`, `GET /api/detection/{id}` |
| Alerts & Incidents | `GET /api/alerts`, `GET /api/alerts/{id}`, `PATCH /api/alerts/{id}`, `POST /api/alerts/{id}/resolve`, `GET /api/incidents`, `GET /api/incidents/{id}` |
| Models & Analytics | `GET /api/models`, `GET /api/models/metrics`, `POST /api/models/retrain`, `PATCH /api/models/autoencoder/threshold`, `GET /api/analytics/datasets` |
| Threat Intel | `GET /api/analytics/threat-intel/status`, `POST /api/analytics/threat-intel/lookup`, `GET /api/analytics/threat-intel/history` |
| Prevention | `GET /api/prevention/blocklist`, `POST /api/prevention/block`, `POST /api/prevention/unblock`, `GET /api/prevention/history`, `GET /api/prevention/rules` |
| Reports & Settings | `GET /api/reports`, `POST /api/reports/generate`, `GET /api/reports/download/{filename}`, `GET /api/settings`, `PATCH /api/settings` |
| WebSockets | `/ws/monitoring`, `/ws/alerts`, `/ws/dashboard` |

---

## 12. Known Limitations & Troubleshooting

- **Windows Smart App Control**: On Windows 11 systems with Smart App Control (`VerifiedAndReputablePolicyState = 1`), unsigned native extensions in newer wheels (such as `torch+cu126`'s `c10_cuda.dll`, `pyarrow._compute`, or `psycopg-binary` `pq.dll`) may be blocked. Use `torch==2.6.0+cpu`, pure-Python `sqlalchemy==2.0.38` (`--no-binary sqlalchemy`), `pandas==2.3.3`, and `pg8000` on Windows, or run the Docker Linux containers for CUDA/PostgreSQL native extensions.
- **External Threat Intelligence**: AbuseIPDB and VirusTotal lookups require API keys in `.env` and intentionally skip private/loopback IP ranges.
- **Dataset Availability**: Only datasets placed in `datasets/raw/` (or `MachineLearningCVE/`) can be trained and evaluated locally.

---

## 13. Windows Scripts, Docker, and Database Backup / Restore

### Windows Convenience Scripts
```powershell
# 1. First-time setup (venv, Python deps, Npcap check, .env, Alembic migrations, frontend deps)
powershell -ExecutionPolicy Bypass -File .\scripts\setup_windows.ps1

# 2. Provision initial SUPER_ADMIN (prompts securely for password)
.\.venv\Scripts\python.exe -m backend.app.cli create-super-admin --username admin --email admin@example.com

# 3. Start backend (127.0.0.1:8000) and frontend (localhost:5173)
powershell -ExecutionPolicy Bypass -File .\scripts\start_windows.ps1
```

### Database Backup & Restore
```powershell
# Create atomic SQLite backup (or pg_dump for PostgreSQL)
.\.venv\Scripts\python.exe -m backend.app.cli backup-db --output .\backups\sentinelx_backup.db

# Restore from backup
.\.venv\Scripts\python.exe -m backend.app.cli restore-db --input .\backups\sentinelx_backup.db
```

### Docker Deployment
```powershell
cp .env.example .env
# Set strong SECRET_KEY, POSTGRES_PASSWORD, and APP_ENV=production in .env
docker compose up -d --build
```
Note: Containerized deployments run with isolated container networking by default and cannot capture physical host NIC traffic unless explicitly configured on Linux with `network_mode: host` and `NET_RAW` / `NET_ADMIN` capabilities.

