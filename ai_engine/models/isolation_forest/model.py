"""Isolation Forest unsupervised anomaly detection model."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Dict, List, Optional

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.metrics import f1_score


class IsolationForestAnomalyModel:
    """Isolation Forest baseline trained on benign traffic with validation-calibrated threshold."""

    def __init__(
        self,
        n_estimators: int = 200,
        max_samples: int | str = 2048,
        contamination: str | float = "auto",
        random_state: int = 42,
    ) -> None:
        self.n_estimators = n_estimators
        self.max_samples = max_samples
        self.contamination = contamination
        self.random_state = random_state
        self.model = IsolationForest(
            n_estimators=n_estimators,
            max_samples=max_samples,
            contamination=contamination,
            random_state=random_state,
            n_jobs=-1,
        )
        self.threshold_: Optional[float] = None
        self.calibration_info_: Dict[str, float] = {}
        self.feature_names_: List[str] = []

    def fit(
        self,
        X_train_benign: np.ndarray,
        X_val: np.ndarray,
        y_val_binary: np.ndarray,
        feature_names: Optional[List[str]] = None,
    ) -> "IsolationForestAnomalyModel":
        self.feature_names_ = feature_names or [f"f_{i}" for i in range(X_train_benign.shape[1])]
        self.model.fit(X_train_benign)
        self.calibrate_threshold(X_val, y_val_binary)
        return self

    def raw_anomaly_signal(self, X: np.ndarray) -> np.ndarray:
        """Higher values indicate stronger anomaly (-decision_function)."""
        return (-self.model.decision_function(X)).astype(np.float32)

    def calibrate_threshold(self, X_val: np.ndarray, y_val_binary: np.ndarray) -> float:
        signals = self.raw_anomaly_signal(X_val)
        benign_sig = signals[y_val_binary == 0]
        if len(benign_sig) == 0:
            benign_sig = signals

        p95 = float(np.quantile(benign_sig, 0.95))
        median = float(np.median(benign_sig))

        if len(np.unique(y_val_binary)) > 1:
            candidates = np.quantile(benign_sig, np.linspace(0.75, 0.99, 35))
            best_thr = p95
            best_f1 = -1.0
            for cand in candidates:
                preds = (signals >= cand).astype(np.int64)
                score = float(f1_score(y_val_binary, preds, zero_division=0))
                if score > best_f1:
                    best_f1 = score
                    best_thr = float(cand)
            self.threshold_ = best_thr
            self.calibration_info_ = {
                "calibrated_threshold": best_thr,
                "validation_f1_at_threshold": best_f1,
                "benign_p95_signal": p95,
                "benign_median_signal": median,
            }
        else:
            self.threshold_ = p95
            self.calibration_info_ = {
                "calibrated_threshold": p95,
                "benign_p95_signal": p95,
                "benign_median_signal": median,
            }
        return self.threshold_

    def anomaly_score(self, X: np.ndarray) -> np.ndarray:
        """Normalize raw signal to [0, 1] centered around calibrated threshold (0.5 at threshold)."""
        if self.threshold_ is None:
            raise RuntimeError("IsolationForest threshold has not been calibrated.")
        sig = self.raw_anomaly_signal(X)
        scores = 1.0 / (1.0 + np.exp(-6.0 * (sig - self.threshold_)))
        return np.clip(scores, 0.0, 1.0).astype(np.float32)

    def predict(self, X: np.ndarray) -> np.ndarray:
        if self.threshold_ is None:
            raise RuntimeError("IsolationForest threshold has not been calibrated.")
        return (self.raw_anomaly_signal(X) >= self.threshold_).astype(np.int64)

    def save(self, directory: str | Path) -> Path:
        out_dir = Path(directory)
        out_dir.mkdir(parents=True, exist_ok=True)
        model_path = out_dir / "isolation_forest.joblib"
        joblib.dump(self, model_path)
        meta = {
            "model_type": "isolation_forest",
            "n_estimators": self.n_estimators,
            "max_samples": self.max_samples,
            "threshold": self.threshold_,
            "calibration_info": self.calibration_info_,
            "num_features": len(self.feature_names_),
        }
        (out_dir / "metadata.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
        return model_path

    @classmethod
    def load(cls, directory: str | Path) -> "IsolationForestAnomalyModel":
        return joblib.load(Path(directory) / "isolation_forest.joblib")
