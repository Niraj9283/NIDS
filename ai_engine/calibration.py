"""Confidence calibration: Temperature scaling, Brier score, ECE, and reliability diagrams."""

from __future__ import annotations

from typing import Any, Dict, List

import numpy as np
from scipy.optimize import minimize_scalar


def compute_brier_score(y_true_bin: np.ndarray, y_prob_pos: np.ndarray) -> float:
    """Compute binary Brier score (mean squared error of predicted probabilities)."""
    yt = np.asarray(y_true_bin, dtype=np.float64).ravel()
    yp = np.clip(np.asarray(y_prob_pos, dtype=np.float64).ravel(), 0.0, 1.0)
    if len(yt) == 0:
        return 0.0
    return float(np.mean((yp - yt) ** 2))


def compute_expected_calibration_error(
    y_true_bin: np.ndarray,
    y_prob_pos: np.ndarray,
    n_bins: int = 10,
) -> Dict[str, Any]:
    """Compute Expected Calibration Error (ECE), Brier score, and reliability diagram bins."""
    yt = np.asarray(y_true_bin, dtype=np.float64).ravel()
    yp = np.clip(np.asarray(y_prob_pos, dtype=np.float64).ravel(), 0.0, 1.0)
    n = len(yt)
    if n == 0:
        return {"ece": 0.0, "brier_score": 0.0, "reliability_diagram": []}

    edges = np.linspace(0.0, 1.0, n_bins + 1)
    ece = 0.0
    bins_out: List[Dict[str, Any]] = []

    for i in range(n_bins):
        lo, hi = float(edges[i]), float(edges[i + 1])
        if i == n_bins - 1:
            mask = (yp >= lo) & (yp <= hi)
        else:
            mask = (yp >= lo) & (yp < hi)
        cnt = int(np.sum(mask))
        if cnt > 0:
            avg_conf = float(np.mean(yp[mask]))
            emp_acc = float(np.mean(yt[mask]))
            ece += (cnt / n) * abs(emp_acc - avg_conf)
        else:
            avg_conf = round((lo + hi) / 2.0, 3)
            emp_acc = 0.0
        bins_out.append(
            {
                "bin_lower": round(lo, 2),
                "bin_upper": round(hi, 2),
                "avg_confidence": round(avg_conf, 4),
                "empirical_accuracy": round(emp_acc, 4),
                "count": cnt,
            }
        )

    return {
        "ece": round(float(ece), 6),
        "brier_score": round(compute_brier_score(yt, yp), 6),
        "reliability_diagram": bins_out,
    }


class TemperatureScaler:
    """Post-hoc temperature scaling calibrator fitted on validation probability distributions."""

    def __init__(self, temperature: float = 1.0) -> None:
        self.temperature = max(0.05, float(temperature))

    @staticmethod
    def _probs_to_log_probs(probs: np.ndarray) -> np.ndarray:
        return np.log(np.clip(probs, 1e-12, 1.0))

    def fit(self, val_probs: np.ndarray, y_val: np.ndarray) -> "TemperatureScaler":
        log_p = self._probs_to_log_probs(np.asarray(val_probs, dtype=np.float64))
        y_arr = np.asarray(y_val, dtype=np.int64).ravel()
        if len(y_arr) == 0:
            return self

        def _nll(temp: float) -> float:
            scaled = log_p / temp
            scaled -= np.max(scaled, axis=1, keepdims=True)
            exp_s = np.exp(scaled)
            probs = exp_s / np.sum(exp_s, axis=1, keepdims=True)
            chosen = probs[np.arange(len(y_arr)), y_arr]
            return float(-np.mean(np.log(np.clip(chosen, 1e-12, 1.0))))

        res = minimize_scalar(_nll, bounds=(0.1, 10.0), method="bounded")
        if res.success and np.isfinite(res.x):
            self.temperature = float(res.x)
        return self

    def calibrate(self, probs: np.ndarray) -> np.ndarray:
        arr = np.asarray(probs, dtype=np.float64)
        single = arr.ndim == 1
        if single:
            arr = arr[np.newaxis, :]
        log_p = self._probs_to_log_probs(arr) / self.temperature
        log_p -= np.max(log_p, axis=1, keepdims=True)
        exp_s = np.exp(log_p)
        cal = exp_s / np.sum(exp_s, axis=1, keepdims=True)
        return cal[0] if single else cal


def calibrate_anomaly_score(raw_score: float, threshold: float = 0.5) -> float:
    """Map an anomaly score smoothly into [0, 1] centered at 0.5 when raw_score == threshold."""
    if not np.isfinite(raw_score):
        return 0.0
    if threshold <= 0:
        return float(np.clip(raw_score, 0.0, 1.0))
    ratio = (raw_score - threshold) / max(1e-6, threshold)
    return float(1.0 / (1.0 + np.exp(-3.0 * ratio)))
