# SentinelX Dataset Integration & Audit Report

Generated: 2026-12-07

## 1. Raw Dataset Inventory

| Dataset | Status on Disk | Location | Files |
|---|---|---|---|
| **CIC-IDS2017** | **Available** | `MachineLearningCVE/` (auto-discovered alongside `datasets/raw/CIC-IDS2017/`) | 8 CSV files (~843.66 MiB) |
| **CSE-CIC-IDS2018** | Not Available | `datasets/raw/CSE-CIC-IDS2018/` | Adapter implemented (`CSECICIDS2018Adapter`); raw files not present |
| **UNSW-NB15** | Not Available | `datasets/raw/UNSW-NB15/` | Adapter implemented (`UNSWNB15Adapter`); raw files not present |
| **NSL-KDD** | Not Available | `datasets/raw/NSL-KDD/` | Adapter implemented (`NSLKDDAdapter`); raw files not present |

Original raw files in `MachineLearningCVE/` were streamed read-only in 100,000-row chunks and left completely unmodified.

---

## 2. CIC-IDS2017 Profiling Findings

### File Inventory (`MachineLearningCVE/`)
1. `Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv` — 73.55 MiB
2. `Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv` — 73.34 MiB
3. `Friday-WorkingHours-Morning.pcap_ISCX.csv` — 55.62 MiB
4. `Monday-WorkingHours.pcap_ISCX.csv` — 168.73 MiB
5. `Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv` — 79.25 MiB
6. `Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv` — 49.61 MiB
7. `Tuesday-WorkingHours.pcap_ISCX.csv` — 128.82 MiB
8. `Wednesday-workingHours.pcap_ISCX.csv` — 214.74 MiB

### Dimensions & Data Quality Audit
- **Total raw rows**: `2,830,743`
- **Columns per raw file**: `79` (`78` feature columns including duplicate `Fwd Header Length` mangled by pandas as `Fwd Header Length.1`, plus `Label`)
- **Deduplicated feature columns extracted**: `77` (`CIC_FLOW_FEATURES`)
- **Missing (`NaN`) cells**: `1,358` (all in `Flow Bytes/s`)
- **Infinite (`±inf`) cells**: `4,376` (`Flow Packets/s`: `2,867`; `Flow Bytes/s`: `1,509`)
- **Exact duplicate rows detected during streaming profile**: `308,381` (`10.89%` of raw dataset)
- **Total unique deduplicated rows retained after cleaning**: `2,499,543` (`datasets/processed/cic_ids2017_clean.pkl`)

### Full Class Distribution (Raw Rows, All 15 Classes Preserved)
| Class Label | Raw Count | Share |
|---|---:|---:|
| `BENIGN` | 2,273,097 | 80.30% |
| `DoS Hulk` | 231,073 | 8.16% |
| `PortScan` | 158,930 | 5.61% |
| `DDoS` | 128,027 | 4.52% |
| `DoS GoldenEye` | 10,293 | 0.36% |
| `FTP-Patator` | 7,938 | 0.28% |
| `SSH-Patator` | 5,897 | 0.21% |
| `DoS slowloris` | 5,796 | 0.20% |
| `DoS Slowhttptest` | 5,499 | 0.19% |
| `Bot` | 1,966 | 0.069% |
| `Web Attack - Brute Force` | 1,507 | 0.053% |
| `Web Attack - XSS` | 652 | 0.023% |
| `Infiltration` | 36 | 0.0013% |
| `Web Attack - Sql Injection` | 21 | 0.0007% |
| `Heartbleed` | 11 | 0.0004% |

---

## 3. Canonical Feature Schema & Anti-Leakage Methodology

- **Canonical Schema (`ai_engine/feature_extraction/network_features.py`)**: Defines 18 cross-dataset flow features with explicit units (microseconds for duration/IAT, bytes, counts, packets/s, bytes/s, TCP flag counts).
- **No Fabrication Rule (`ai_engine/feature_extraction/feature_mapping.py`)**: Dataset adapters apply verified unit conversions (e.g., UNSW-NB15 `dur` seconds × `1e6` -> `flow_duration_us`; `sinpkt`/`dinpkt` ms × `1e3` -> microseconds) and leave unmeasured features as `NaN` with explicit `MappingReport.unavailable_features`.
- **Zero-Leakage Splitting (`ai_engine/preprocessing/adapters.py`)**:
  1. Exact feature+label duplicates are dropped **before** splitting (`2,499,543` unique rows).
  2. Stratified 70% / 15% / 15% split (`105,000` train / `22,500` val / `22,500` test, preserving all 15 classes including `Heartbleed`, `Infiltration`, and `Web Attack - Sql Injection`).
  3. `SentinelXPreprocessingPipeline` fits variance thresholding (`8` constant zero-variance columns dropped -> `69` features retained), median imputation, quantile outlier clipping `(0.0005, 0.9995)`, signed `log1p`, `RobustScaler`, and `StandardScaler` **exclusively on the training split**.
  4. Dropped constant columns on train: `Bwd PSH Flags`, `Bwd URG Flags`, `Fwd Avg Bytes/Bulk`, `Fwd Avg Packets/Bulk`, `Fwd Avg Bulk Rate`, `Bwd Avg Bytes/Bulk`, `Bwd Avg Packets/Bulk`, `Bwd Avg Bulk Rate`.

---

## 4. Verified Model Evaluation Results (Held-Out Test Split)

All metrics below are directly measured on the held-out test set (`22,500` flows; `22,444` ordered sequences for LSTM):

| Model | Accuracy | Precision (W) | Recall (W) | F1 (W) | Macro F1 | FPR | FNR | ROC-AUC | PR-AUC | Latency / Sample |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **XGBoost** | 99.86% | 99.86% | 99.86% | 99.86% | 91.43% | 0.10% | 0.10% | 0.9999 | 0.9997 | 0.0119 ms |
| **FT-Transformer** | 99.65% | 99.65% | 99.65% | 99.65% | 76.81% | 0.21% | 0.65% | 0.9995 | 0.9986 | 0.0861 ms |
| **LSTM (seq=8)** | 98.85% | 99.25% | 98.85% | 99.01% | 70.67% | 1.19% | 0.65% | 0.9995 | 0.9982 | 0.0183 ms |
| **Autoencoder (AE)** | 92.12% | 92.12% | 92.12% | 92.12% | 86.09% | 4.76% | 23.03% | 0.9373 | 0.7981 | 0.0019 ms |

- **Autoencoder Calibration** (trained strictly on benign training flows; threshold calibrated on validation split):
  - Calibrated Threshold: `0.03013`
  - Validation F1 at Threshold: `0.7733`
  - Benign Median Reconstruction MSE: `0.00343`
  - Benign 95th-Percentile MSE: `0.02829`

- **Top Global SHAP Attributions (XGBoost TreeExplainer)**:
  1. `Destination Port` (`0.9828`)
  2. `Init_Win_bytes_backward` (`0.5344`)
  3. `min_seg_size_forward` (`0.3421`)
  4. `Bwd Packets/s` (`0.2996`)
  5. `Init_Win_bytes_forward` (`0.2983`)

---

## 5. Independent Cross-Day & Cross-Dataset Evaluation

### Cross-Day Domain-Shift Evaluation (CIC-IDS2017)
- **Train Split**: Monday + Tuesday + Wednesday captures (`102,000` training samples; contains DoS, FTP/SSH-Patator, Heartbleed, Benign)
- **Test Split**: Unseen Thursday + Friday captures (`80,000` test samples; contains unseen PortScan, DDoS, Bot, Infiltration, WebAttacks)
- **Observed Results**:
  - Accuracy: `85.71%`
  - Benign Recall / Specificity: `99.94%` (`FPR = 0.06%`, 37 / 62,369 false alarms)
  - Attack Precision: `99.41%`
  - Attack Recall: `35.39%` (`FNR = 64.61%` on brand-new attack families not present in Mon–Wed training captures)
  - ROC-AUC: `0.7698` | PR-AUC: `0.7230`

### Cross-Dataset Canonical Evaluation
- `CSE-CIC-IDS2018`, `UNSW-NB15`, and `NSL-KDD` are recorded as `not_available_on_disk` because their raw CSV/TXT files have not been placed into `datasets/raw/`. No metrics were fabricated.
