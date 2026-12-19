"""End-to-end leakage-free preprocessing pipeline with persistence."""

from __future__ import annotations

from pathlib import Path
from typing import Dict, List, Optional, Tuple

import joblib
import numpy as np
import pandas as pd

from ai_engine.preprocessing.clean_data import deduplicate_columns
from ai_engine.preprocessing.encoding import AttackLabelEncoder, map_attack_family
from ai_engine.preprocessing.feature_scaling import SafeFlowScaler
from ai_engine.preprocessing.feature_selection import FlowFeatureSelector


class SentinelXPreprocessingPipeline:
    """Leakage-free preprocessing pipeline fitted solely on training splits."""

    SCHEMA_VERSION = "cic_flow_v1"

    def __init__(
        self,
        dataset_name: str = "CIC-IDS2017",
        scaling_method: str = "robust",
        variance_threshold: float = 0.0,
        use_family_labels: bool = False,
        schema_version: str = SCHEMA_VERSION,
    ) -> None:
        self.dataset_name = dataset_name
        self.scaling_method = scaling_method
        self.variance_threshold = variance_threshold
        self.use_family_labels = use_family_labels
        self.schema_version = schema_version

        self.feature_selector = FlowFeatureSelector(variance_threshold=variance_threshold)
        self.scaler = SafeFlowScaler(method=scaling_method)
        self.label_encoder = AttackLabelEncoder()
        self.input_feature_names_: List[str] = []
        self.selected_feature_names_: List[str] = []
        self.is_fitted_: bool = False

    def fit(
        self,
        X_train: pd.DataFrame,
        y_train: Optional[pd.Series] = None,
    ) -> "SentinelXPreprocessingPipeline":
        X_clean, _ = deduplicate_columns(X_train)
        # Keep only numeric columns
        numeric_cols = [
            col for col in X_clean.columns if pd.api.types.is_numeric_dtype(X_clean[col])
        ]
        if not numeric_cols:
            # Attempt coercion if strings were passed
            X_num = X_clean.apply(pd.to_numeric, errors="coerce")
            numeric_cols = list(X_num.columns)
        else:
            X_num = X_clean[numeric_cols]

        self.input_feature_names_ = list(X_num.columns)
        X_selected = self.feature_selector.fit_transform(X_num)
        self.selected_feature_names_ = list(X_selected.columns)
        self.scaler.fit(X_selected.to_numpy(dtype=np.float64, copy=False))

        if y_train is not None:
            labels = (
                [map_attack_family(str(v)) for v in y_train]
                if self.use_family_labels
                else [str(v).strip() for v in y_train]
            )
            self.label_encoder.fit(labels)

        self.is_fitted_ = True
        return self

    def validate_input(self, X: pd.DataFrame, min_matched_features: int = 5) -> Dict[str, object]:
        """Validate feature names, ordering, numeric types, and schema compatibility before inference."""
        if not self.is_fitted_:
            raise RuntimeError("Pipeline must be fitted before validate_input().")
        if X is None or len(X) == 0:
            raise ValueError("Incompatible input: empty feature DataFrame.")
        X_clean, dropped_dups = deduplicate_columns(X)
        matched = [col for col in self.input_feature_names_ if col in X_clean.columns]
        if len(matched) < min_matched_features:
            raise ValueError(
                f"Incompatible feature schema: matched {len(matched)} of {len(self.input_feature_names_)} "
                f"expected features (minimum required: {min_matched_features})."
            )
        missing_cols = [col for col in self.input_feature_names_ if col not in X_clean.columns]
        return {
            "schema_version": getattr(self, "schema_version", self.SCHEMA_VERSION),
            "matched_features": len(matched),
            "expected_features": len(self.input_feature_names_),
            "missing_features": missing_cols,
            "dropped_duplicate_columns": dropped_dups,
        }

    def transform_features(self, X: pd.DataFrame) -> np.ndarray:
        if not self.is_fitted_:
            raise RuntimeError("Pipeline must be fitted before transform_features().")
        if X is None or len(X) == 0:
            raise ValueError("Cannot transform empty DataFrame.")
        X_clean, _ = deduplicate_columns(X)
        # Align columns strictly to input_feature_names_ ordering
        aligned = pd.DataFrame(index=X_clean.index)
        for col in self.input_feature_names_:
            if col in X_clean.columns:
                aligned[col] = pd.to_numeric(X_clean[col], errors="coerce")
            else:
                aligned[col] = np.nan
        X_selected = self.feature_selector.transform(aligned)
        return self.scaler.transform(X_selected.to_numpy(dtype=np.float64, copy=False))

    def transform_labels(self, y: pd.Series) -> Tuple[np.ndarray, np.ndarray]:
        """Return (multiclass_encoded, binary_encoded)."""
        labels = (
            [map_attack_family(str(v)) for v in y]
            if self.use_family_labels
            else [str(v).strip() for v in y]
        )
        return self.label_encoder.transform(labels), self.label_encoder.transform_binary(labels)

    def fit_transform(
        self,
        X_train: pd.DataFrame,
        y_train: pd.Series,
    ) -> Tuple[np.ndarray, np.ndarray, np.ndarray]:
        self.fit(X_train, y_train)
        X_arr = self.transform_features(X_train)
        y_multi, y_bin = self.transform_labels(y_train)
        return X_arr, y_multi, y_bin

    def save(self, path: str | Path) -> Path:
        out_path = Path(path)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(self, out_path)
        return out_path

    @classmethod
    def load(cls, path: str | Path) -> "SentinelXPreprocessingPipeline":
        return joblib.load(Path(path))

    def metadata(self) -> Dict[str, object]:
        return {
            "dataset_name": self.dataset_name,
            "schema_version": getattr(self, "schema_version", self.SCHEMA_VERSION),
            "scaling_method": self.scaling_method,
            "num_input_features": len(self.input_feature_names_),
            "num_selected_features": len(self.selected_feature_names_),
            "dropped_constant_features": self.feature_selector.dropped_columns_,
            "classes": self.label_encoder.classes_,
            "use_family_labels": self.use_family_labels,
        }
