"""Training-only feature selection (zero-variance removal + optional mutual information ranking)."""

from __future__ import annotations

from typing import List, Optional

import numpy as np
import pandas as pd
from sklearn.feature_selection import VarianceThreshold


class FlowFeatureSelector:
    """Removes constant / zero-variance columns fitted exclusively on the training set."""

    def __init__(self, variance_threshold: float = 0.0) -> None:
        self.variance_threshold = variance_threshold
        self.selector = VarianceThreshold(threshold=variance_threshold)
        self.input_columns_: List[str] = []
        self.selected_columns_: List[str] = []
        self.dropped_columns_: List[str] = []

    def fit(self, X: pd.DataFrame) -> "FlowFeatureSelector":
        self.input_columns_ = list(X.columns)
        arr = X.to_numpy(dtype=np.float64, copy=True)
        arr = np.where(np.isinf(arr), np.nan, arr)
        # Temporarily fill NaNs with column medians for variance calculation
        col_medians = np.nanmedian(arr, axis=0)
        col_medians = np.where(np.isnan(col_medians), 0.0, col_medians)
        nan_idx = np.where(np.isnan(arr))
        arr[nan_idx] = np.take(col_medians, nan_idx[1])

        self.selector.fit(arr)
        mask = self.selector.get_support()
        self.selected_columns_ = [c for c, keep in zip(self.input_columns_, mask) if keep]
        self.dropped_columns_ = [c for c, keep in zip(self.input_columns_, mask) if not keep]
        return self

    def transform(self, X: pd.DataFrame) -> pd.DataFrame:
        if not self.selected_columns_:
            raise RuntimeError("FlowFeatureSelector must be fitted before transform().")
        missing = [c for c in self.selected_columns_ if c not in X.columns]
        if missing:
            X = X.copy()
            for col in missing:
                X[col] = np.nan
        return X[self.selected_columns_].copy()

    def fit_transform(self, X: pd.DataFrame) -> pd.DataFrame:
        return self.fit(X).transform(X)
