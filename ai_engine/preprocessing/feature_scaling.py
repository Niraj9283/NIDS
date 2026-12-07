"""Leakage-free numeric imputation, clipping, and scaling fitted strictly on training data."""

from __future__ import annotations

from typing import Optional

import numpy as np
from sklearn.impute import SimpleImputer
from sklearn.preprocessing import RobustScaler, StandardScaler


class SafeFlowScaler:
    """Median imputer + quantile outlier clipper + signed log1p compression + Robust/Standard scaler."""

    def __init__(
        self,
        method: str = "robust",
        clip_quantiles: tuple[float, float] = (0.0005, 0.9995),
        use_log1p: bool = True,
    ) -> None:
        self.method = method
        self.clip_quantiles = clip_quantiles
        self.use_log1p = use_log1p
        self.imputer = SimpleImputer(strategy="median")
        if method == "robust":
            self.scaler = RobustScaler()
        elif method == "standard":
            self.scaler = StandardScaler()
        else:
            raise ValueError(f"Unsupported scaling method: {method}")
        self.post_scaler = StandardScaler()
        self.lower_bounds_: Optional[np.ndarray] = None
        self.upper_bounds_: Optional[np.ndarray] = None

    @staticmethod
    def _signed_log1p(arr: np.ndarray) -> np.ndarray:
        return np.sign(arr) * np.log1p(np.abs(arr))

    def fit(self, X: np.ndarray) -> "SafeFlowScaler":
        X_arr = np.asarray(X, dtype=np.float64)
        X_arr = np.where(np.isinf(X_arr), np.nan, X_arr)
        X_imp = self.imputer.fit_transform(X_arr)
        low_q, high_q = self.clip_quantiles
        self.lower_bounds_ = np.quantile(X_imp, low_q, axis=0)
        self.upper_bounds_ = np.quantile(X_imp, high_q, axis=0)
        X_clipped = np.clip(X_imp, self.lower_bounds_, self.upper_bounds_)
        if self.use_log1p:
            X_clipped = self._signed_log1p(X_clipped)
        X_scaled = self.scaler.fit_transform(X_clipped)
        self.post_scaler.fit(X_scaled)
        return self

    def transform(self, X: np.ndarray) -> np.ndarray:
        if self.lower_bounds_ is None or self.upper_bounds_ is None:
            raise RuntimeError("SafeFlowScaler must be fitted before transform().")
        X_arr = np.asarray(X, dtype=np.float64)
        X_arr = np.where(np.isinf(X_arr), np.nan, X_arr)
        X_imp = self.imputer.transform(X_arr)
        X_clipped = np.clip(X_imp, self.lower_bounds_, self.upper_bounds_)
        if self.use_log1p:
            X_clipped = self._signed_log1p(X_clipped)
        X_scaled = self.scaler.transform(X_clipped)
        return self.post_scaler.transform(X_scaled).astype(np.float32)

    def fit_transform(self, X: np.ndarray) -> np.ndarray:
        return self.fit(X).transform(X)
