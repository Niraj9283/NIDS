# SentinelX Model Evaluation Report

Dataset: **CIC-IDS2017** (`MachineLearningCVE/`, 8 CSV files, `2,830,743` raw rows → `2,499,543` deduplicated unique rows).  
Split: Stratified `105,000` train / `22,500` validation / `22,500` held-out test (`22,444` ordered sequences for LSTM), preserving all **15** traffic classes.  
Preprocessing: `69` features retained after training-only zero-variance removal (`8` constant columns dropped), quantile clipping `(0.0005, 0.9995)`, signed `log1p`, `RobustScaler`, and `StandardScaler` fit strictly on training data.

---

## 1. Held-Out Test Comparison Across All 5 Models

| Model | Type | Accuracy | Precision (W) | Recall (W) | F1 (W) | Macro F1 | FPR | FNR | ROC-AUC | PR-AUC | Latency / Sample |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **XGBoost** | Supervised GBDT | 99.86% | 99.86% | 99.86% | 99.86% | 91.43% | 0.10% | 0.10% | 0.9999 | 0.9997 | 0.0119 ms |
| **FT-Transformer** | Deep Tabular Transformer | 99.65% | 99.65% | 99.65% | 99.65% | 76.81% | 0.21% | 0.65% | 0.9995 | 0.9986 | 0.0861 ms |
| **LSTM (seq=8)** | Sequential RNN | 98.85% | 99.25% | 98.85% | 99.01% | 70.67% | 1.19% | 0.65% | 0.9995 | 0.9982 | 0.0183 ms |
| **Autoencoder** | Unsupervised Neural | 92.12% | 92.12% | 92.12% | 92.12% | 86.09% | 4.76% | 23.03% | 0.9373 | 0.7981 | 0.0019 ms |
| **Isolation Forest** | Unsupervised Tree | 88.72% | 92.26% | 88.72% | 89.60% | 83.44% | 12.45% | 5.60% | 0.9423 | 0.6564 | — |

---

## 2. Anomaly Detection Comparison (Autoencoder vs. Isolation Forest)

- **Autoencoder** (trained on benign traffic only; validation-calibrated threshold `0.03013`):
  - Higher precision (`76.91%` anomaly precision) and lower false-positive rate (`4.76%`, `888 / 18,658` benign flows).
  - Anomaly Recall: `76.97%` (`2,957 / 3,842` attacks).
- **Isolation Forest** (`n_estimators=200`, `max_samples=4096`, validation-calibrated threshold):
  - Higher anomaly recall (`94.40%`, `3,627 / 3,842` attacks, `FNR = 5.60%`) and higher ROC-AUC (`0.9423`).
  - Higher false-positive rate (`12.45%`, `2,323 / 18,658` benign flows).
- **Hybrid Design Justification**: Requiring corroboration between Autoencoder and Isolation Forest (or behavioural/rule evidence) captures unknown deviations while keeping false alarms controlled.

---

## 3. Independent Cross-Day Domain-Shift Evaluation

- **Train Days**: Monday + Tuesday + Wednesday (`102,000` samples; Benign, DoS, FTP/SSH-Patator, Heartbleed)
- **Test Days**: Unseen Thursday + Friday (`80,000` samples; unseen PortScan, DDoS, Bot, Infiltration, WebAttacks)
- **Observed Result**: Accuracy `85.71%`, Benign Recall `99.94%` (`FPR = 0.06%`), Attack Precision `99.41%`, Attack Recall `35.39%` (`FNR = 64.61%`), ROC-AUC `0.7698`, PR-AUC `0.7230`.
- **Conclusion**: Supervised classifiers achieve very low false alarms on unseen days (`0.06%` FPR), while unseen attack families require complementary anomaly & behavioural detection rather than relying solely on supervised labels.
