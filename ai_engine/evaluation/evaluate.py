"""Model evaluation orchestrator for all SentinelX models."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import numpy as np

from ai_engine.evaluation.confusion_matrix import build_confusion_matrix_payload
from ai_engine.evaluation.metrics import (
    compute_classification_metrics,
    measure_inference_latency,
)


def evaluate_supervised_model(
    model_name: str,
    model: Any,
    X_test: np.ndarray,
    y_test: np.ndarray,
    class_names: List[str],
    benign_index: int = 0,
    extra_info: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Evaluate a supervised classifier (XGBoost, FT-Transformer, LSTM) on held-out test data."""
    probs = model.predict_proba(X_test)
    preds = np.argmax(probs, axis=1)
    metrics = compute_classification_metrics(
        y_true=y_test,
        y_pred=preds,
        y_prob=probs,
        benign_index=benign_index,
        class_names=class_names,
    )
    cm = build_confusion_matrix_payload(y_test, preds, class_names=class_names)
    latency = measure_inference_latency(model.predict_proba, X_test)
    result: Dict[str, Any] = {
        "model_name": model_name,
        "evaluated_at": datetime.now(timezone.utc).isoformat(),
        "metrics": metrics,
        "confusion_matrix": cm,
        "inference_latency": latency,
    }
    if extra_info:
        result["details"] = extra_info
    return result


def evaluate_autoencoder_model(
    model: Any,
    X_test: np.ndarray,
    y_test_binary: np.ndarray,
) -> Dict[str, Any]:
    """Evaluate Autoencoder anomaly detector against binary benign/attack ground truth."""
    scores = model.anomaly_score(X_test)
    preds = model.predict(X_test)
    metrics = compute_classification_metrics(
        y_true=y_test_binary,
        y_pred=preds,
        y_prob=scores,
        benign_index=0,
        class_names=["Benign", "Anomaly"],
    )
    cm = build_confusion_matrix_payload(y_test_binary, preds, class_names=["Benign", "Anomaly"])
    latency = measure_inference_latency(model.anomaly_score, X_test)
    return {
        "model_name": "autoencoder",
        "evaluated_at": datetime.now(timezone.utc).isoformat(),
        "metrics": metrics,
        "confusion_matrix": cm,
        "inference_latency": latency,
        "details": {
            "calibrated_threshold": model.threshold_,
            "calibration_info": model.calibration_info_,
        },
    }


def save_evaluation_report(report: Dict[str, Any], out_path: str | Path) -> Path:
    path = Path(out_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return path
