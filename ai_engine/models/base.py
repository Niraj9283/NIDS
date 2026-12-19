"""Unified inference interface across all supervised and unsupervised SentinelX AI models."""

from __future__ import annotations

import logging
import time
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

import numpy as np

logger = logging.getLogger(__name__)


@dataclass
class UnifiedModelOutput:
    """Standardized prediction contract returned by every SentinelX AI model wrapper."""

    model_name: str
    model_version: str
    predicted_class: str
    class_probabilities: Optional[Dict[str, float]]
    anomaly_score: Optional[float]
    confidence_score: float
    inference_latency_ms: float
    model_available: bool
    prediction_timestamp: str
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def infer_unified(
    model_name: str,
    model: Optional[Any],
    X_scaled: np.ndarray,
    class_names: List[str],
    model_version: str = "v1.0.0",
) -> UnifiedModelOutput:
    """Execute inference through a unified contract, handling missing or corrupted models safely."""
    ts = datetime.now(timezone.utc).isoformat()
    if model is None:
        return UnifiedModelOutput(
            model_name=model_name,
            model_version=model_version,
            predicted_class="UNAVAILABLE",
            class_probabilities=None,
            anomaly_score=None,
            confidence_score=0.0,
            inference_latency_ms=0.0,
            model_available=False,
            prediction_timestamp=ts,
            error=f"Model '{model_name}' is not loaded.",
        )

    t0 = time.perf_counter()
    try:
        if model_name in {"autoencoder", "isolation_forest"}:
            score = float(model.anomaly_score(X_scaled)[0])
            if not np.isfinite(score):
                raise ValueError(f"Non-finite anomaly score from {model_name}")
            latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)
            is_anom = score >= 0.5
            return UnifiedModelOutput(
                model_name=model_name,
                model_version=model_version,
                predicted_class="ANOMALOUS" if is_anom else "NORMAL",
                class_probabilities=None,
                anomaly_score=round(score, 6),
                confidence_score=round(score if is_anom else (1.0 - score), 4),
                inference_latency_ms=latency_ms,
                model_available=True,
                prediction_timestamp=ts,
            )

        probs = np.asarray(model.predict_proba(X_scaled)[0], dtype=np.float64)
        if probs.ndim != 1 or len(probs) == 0 or not np.all(np.isfinite(probs)):
            raise ValueError(f"Invalid probability output from {model_name}")
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        top_idx = int(np.argmax(probs))
        pred_cls = class_names[top_idx] if top_idx < len(class_names) else str(top_idx)
        prob_map = {
            (class_names[i] if i < len(class_names) else str(i)): round(float(probs[i]), 6)
            for i in range(len(probs))
        }
        return UnifiedModelOutput(
            model_name=model_name,
            model_version=model_version,
            predicted_class=pred_cls,
            class_probabilities=prob_map,
            anomaly_score=None,
            confidence_score=round(float(probs[top_idx]), 4),
            inference_latency_ms=latency_ms,
            model_available=True,
            prediction_timestamp=ts,
        )
    except Exception as exc:
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        logger.error("Unified inference failed for model=%s: %s", model_name, exc)
        return UnifiedModelOutput(
            model_name=model_name,
            model_version=model_version,
            predicted_class="ERROR",
            class_probabilities=None,
            anomaly_score=None,
            confidence_score=0.0,
            inference_latency_ms=latency_ms,
            model_available=False,
            prediction_timestamp=ts,
            error=str(exc),
        )
