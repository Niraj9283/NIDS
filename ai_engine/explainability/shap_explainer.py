"""SHAP feature contribution engine for SentinelX."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

import numpy as np


class ShapFeatureExplainer:
    """Computes local and global SHAP attributions using XGBoost TreeExplainer."""

    def __init__(self, xgb_model: Any, feature_names: List[str]) -> None:
        self.xgb_model = xgb_model
        self.feature_names = feature_names
        self._explainer: Optional[Any] = None

    def _get_explainer(self) -> Any:
        if self._explainer is None:
            import shap

            self._explainer = shap.TreeExplainer(self.xgb_model.model)
        return self._explainer

    def explain_instance(
        self,
        x_scaled: np.ndarray,
        predicted_class_idx: int,
        top_k: int = 8,
    ) -> List[Dict[str, Any]]:
        """Compute local SHAP contributions for a single preprocessed flow vector."""
        vec = np.asarray(x_scaled, dtype=np.float32).reshape(1, -1)
        try:
            explainer = self._get_explainer()
            shap_vals = explainer.shap_values(vec)

            if isinstance(shap_vals, list):
                # Older SHAP returns list[class_idx] of shape (1, n_features)
                cls_idx = min(predicted_class_idx, len(shap_vals) - 1)
                contrib = np.asarray(shap_vals[cls_idx])[0]
            else:
                arr = np.asarray(shap_vals)
                if arr.ndim == 3:
                    # Shape (1, n_features, n_classes)
                    cls_idx = min(predicted_class_idx, arr.shape[2] - 1)
                    contrib = arr[0, :, cls_idx]
                elif arr.ndim == 2:
                    contrib = arr[0]
                else:
                    contrib = arr.ravel()
        except Exception:
            # Fallback to model global feature importance * standardized deviation
            importances = getattr(self.xgb_model.model, "feature_importances_", np.ones(vec.shape[1]))
            contrib = vec[0] * importances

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
        return results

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
        except Exception:
            mean_abs = getattr(self.xgb_model.model, "feature_importances_", np.zeros(sample.shape[1]))

        indices = np.argsort(mean_abs)[::-1][:top_k]
        return [
            {
                "feature": self.feature_names[idx] if idx < len(self.feature_names) else f"f_{idx}",
                "mean_abs_shap": round(float(mean_abs[idx]), 5),
            }
            for idx in indices
        ]
