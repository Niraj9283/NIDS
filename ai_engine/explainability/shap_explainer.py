"""SHAP & model-specific feature contribution engine for SentinelX (never fabricates attributions)."""

from __future__ import annotations

import logging
from collections import OrderedDict
from typing import Any, Dict, List, Optional, Tuple

import numpy as np

logger = logging.getLogger(__name__)


class ShapFeatureExplainer:
    """Computes local and global feature attributions with bounded caching and honest failure handling."""

    def __init__(self, xgb_model: Any, feature_names: List[str], cache_size: int = 512) -> None:
        self.xgb_model = xgb_model
        self.feature_names = feature_names
        self._explainer: Optional[Any] = None
        self._cache_size = max(16, int(cache_size))
        self._cache: OrderedDict[Tuple[Any, ...], Dict[str, Any]] = OrderedDict()

    def _get_explainer(self) -> Any:
        if self._explainer is None:
            import shap

            self._explainer = shap.TreeExplainer(self.xgb_model.model)
        return self._explainer

    def _cache_get(self, key: Tuple[Any, ...]) -> Optional[Dict[str, Any]]:
        if key in self._cache:
            self._cache.move_to_end(key)
            return self._cache[key]
        return None

    def _cache_put(self, key: Tuple[Any, ...], val: Dict[str, Any]) -> None:
        self._cache[key] = val
        self._cache.move_to_end(key)
        while len(self._cache) > self._cache_size:
            self._cache.popitem(last=False)

    def explain_with_metadata(
        self,
        x_scaled: np.ndarray,
        predicted_class_idx: int,
        top_k: int = 8,
        model_name: str = "xgboost",
    ) -> Dict[str, Any]:
        """Compute local feature attributions with explicit method, availability, and limitation metadata."""
        vec = np.asarray(x_scaled, dtype=np.float32).reshape(1, -1)
        quantized = tuple(round(float(v), 3) for v in vec[0])
        cache_key = (model_name, int(predicted_class_idx), int(top_k), quantized)
        cached = self._cache_get(cache_key)
        if cached is not None:
            return {**cached, "cached": True}

        if model_name != "xgboost":
            return {
                "explanation_available": False,
                "method": "unsupported",
                "contributions": [],
                "cached": False,
                "limitation": f"TreeExplainer SHAP is not supported for model '{model_name}'; no fabricated attributions generated.",
            }

        try:
            explainer = self._get_explainer()
            shap_vals = explainer.shap_values(vec)

            if isinstance(shap_vals, list):
                cls_idx = min(predicted_class_idx, len(shap_vals) - 1)
                contrib = np.asarray(shap_vals[cls_idx])[0]
            else:
                arr = np.asarray(shap_vals)
                if arr.ndim == 3:
                    cls_idx = min(predicted_class_idx, arr.shape[2] - 1)
                    contrib = arr[0, :, cls_idx]
                elif arr.ndim == 2:
                    contrib = arr[0]
                else:
                    contrib = arr.ravel()
        except Exception as exc:
            logger.warning("SHAP TreeExplainer failed for model=%s: %s", model_name, exc)
            return {
                "explanation_available": False,
                "method": "shap_tree_explainer_failed",
                "contributions": [],
                "cached": False,
                "limitation": f"SHAP computation failed ({exc}); no fabricated attributions generated.",
            }

        indices = np.argsort(np.abs(contrib))[::-1][:top_k]
        results: List[Dict[str, Any]] = []
        for idx in indices:
            val = float(contrib[idx])
            results.append(
                {
                    "feature": self.feature_names[idx] if idx < len(self.feature_names) else f"f_{idx}",
                    "shap_value": round(val, 5),
                    "scaled_value": round(float(vec[0, idx]), 4),
                    "direction": "increases_risk" if val >= 0 else "decreases_risk",
                }
            )
        out = {
            "explanation_available": True,
            "method": "shap_tree_explainer",
            "contributions": results,
            "cached": False,
            "limitation": "SHAP values reflect local feature attribution for the XGBoost model on scaled features.",
        }
        self._cache_put(cache_key, out)
        return out

    def explain_instance(
        self,
        x_scaled: np.ndarray,
        predicted_class_idx: int,
        top_k: int = 8,
    ) -> List[Dict[str, Any]]:
        """Backward-compatible helper returning top SHAP contributions list (empty if SHAP unavailable)."""
        res = self.explain_with_metadata(x_scaled, predicted_class_idx, top_k=top_k)
        return list(res["contributions"])

    def global_importance(self, X_sample: np.ndarray, top_k: int = 15) -> List[Dict[str, Any]]:
        """Compute mean absolute SHAP values across a sample batch."""
        sample = np.asarray(X_sample[: min(500, len(X_sample))], dtype=np.float32)
        if len(sample) == 0:
            return []
        try:
            explainer = self._get_explainer()
            shap_vals = explainer.shap_values(sample)
            if isinstance(shap_vals, list):
                mean_abs = np.mean([np.abs(s).mean(axis=0) for s in shap_vals], axis=0)
            else:
                arr = np.asarray(shap_vals)
                if arr.ndim == 3:
                    mean_abs = np.abs(arr).mean(axis=(0, 2))
                else:
                    mean_abs = np.abs(arr).mean(axis=0)
        except Exception as exc:
            logger.warning("Global SHAP importance failed: %s", exc)
            return []

        indices = np.argsort(mean_abs)[::-1][:top_k]
        return [
            {
                "feature": self.feature_names[idx] if idx < len(self.feature_names) else f"f_{idx}",
                "mean_abs_shap": round(float(mean_abs[idx]), 5),
            }
            for idx in indices
        ]
