"""Comprehensive classification and anomaly detection evaluation metrics."""

from __future__ import annotations

import time
from typing import Any, Callable, Dict, List, Optional

import numpy as np
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    classification_report,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)

from ai_engine.calibration import compute_expected_calibration_error


def compute_binary_error_rates(y_true_bin: np.ndarray, y_pred_bin: np.ndarray) -> Dict[str, float]:
    """Compute False Positive Rate (FPR) and False Negative Rate (FNR)."""
    neg_mask = y_true_bin == 0
    pos_mask = y_true_bin == 1
    fp = int(np.sum((y_pred_bin == 1) & neg_mask))
    tn = int(np.sum((y_pred_bin == 0) & neg_mask))
    fn = int(np.sum((y_pred_bin == 0) & pos_mask))
    tp = int(np.sum((y_pred_bin == 1) & pos_mask))

    fpr = fp / max(1, fp + tn)
    fnr = fn / max(1, fn + tp)
    return {
        "false_positive_rate": float(fpr),
        "false_negative_rate": float(fnr),
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
    }


def compute_classification_metrics(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    y_prob: Optional[np.ndarray] = None,
    benign_index: int = 0,
    class_names: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Compute Accuracy, Precision, Recall, F1, FPR, FNR, ROC-AUC, PR-AUC, and per-class report."""
    acc = float(accuracy_score(y_true, y_pred))
    prec_weighted = float(precision_score(y_true, y_pred, average="weighted", zero_division=0))
    rec_weighted = float(recall_score(y_true, y_pred, average="weighted", zero_division=0))
    f1_weighted = float(f1_score(y_true, y_pred, average="weighted", zero_division=0))
    f1_macro = float(f1_score(y_true, y_pred, average="macro", zero_division=0))

    # Binary attack-vs-benign view for security FPR / FNR / ROC-AUC / PR-AUC
    y_true_bin = (y_true != benign_index).astype(np.int64)
    y_pred_bin = (y_pred != benign_index).astype(np.int64)
    rates = compute_binary_error_rates(y_true_bin, y_pred_bin)

    roc_auc: Optional[float] = None
    pr_auc: Optional[float] = None
    calibration: Optional[Dict[str, Any]] = None
    if y_prob is not None and len(np.unique(y_true_bin)) > 1:
        if y_prob.ndim == 2 and y_prob.shape[1] >= 2:
            attack_prob = 1.0 - y_prob[:, benign_index]
        else:
            attack_prob = np.asarray(y_prob).ravel()
        try:
            roc_auc = float(roc_auc_score(y_true_bin, attack_prob))
        except Exception:
            roc_auc = None
        try:
            pr_auc = float(average_precision_score(y_true_bin, attack_prob))
        except Exception:
            pr_auc = None
        try:
            calibration = compute_expected_calibration_error(y_true_bin, attack_prob, n_bins=10)
        except Exception:
            calibration = None

    per_class = None
    if class_names:
        labels_present = sorted(set(y_true.tolist()) | set(y_pred.tolist()))
        target_names = [class_names[i] if i < len(class_names) else str(i) for i in labels_present]
        per_class = classification_report(
            y_true,
            y_pred,
            labels=labels_present,
            target_names=target_names,
            output_dict=True,
            zero_division=0,
        )

    return {
        "accuracy": acc,
        "precision": prec_weighted,
        "recall": rec_weighted,
        "f1_score": f1_weighted,
        "macro_f1": f1_macro,
        "false_positive_rate": rates["false_positive_rate"],
        "false_negative_rate": rates["false_negative_rate"],
        "roc_auc": roc_auc,
        "pr_auc": pr_auc,
        "calibration": calibration,
        "confusion_binary": {
            "tp": rates["tp"],
            "fp": rates["fp"],
            "tn": rates["tn"],
            "fn": rates["fn"],
        },
        "per_class": per_class,
        "support": int(len(y_true)),
    }


def measure_inference_latency(
    predict_fn: Callable[[np.ndarray], Any],
    X_sample: np.ndarray,
    runs: int = 3,
) -> Dict[str, float]:
    """Measure average batch and per-sample inference latency in milliseconds."""
    if len(X_sample) == 0:
        return {"total_ms": 0.0, "ms_per_sample": 0.0, "samples_tested": 0}
    subset = X_sample[: min(1000, len(X_sample))]
    # Warmup
    _ = predict_fn(subset[: min(64, len(subset))])
    timings: List[float] = []
    for _ in range(runs):
        t0 = time.perf_counter()
        _ = predict_fn(subset)
        timings.append((time.perf_counter() - t0) * 1000.0)
    avg_total_ms = float(np.mean(timings))
    return {
        "total_ms": round(avg_total_ms, 3),
        "ms_per_sample": round(avg_total_ms / max(1, len(subset)), 5),
        "samples_tested": int(len(subset)),
    }
