"""XGBoost intrusion detection classifier (binary and multiclass)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional

import joblib
import numpy as np
from sklearn.utils.class_weight import compute_sample_weight
from xgboost import XGBClassifier


class XGBoostIDSModel:
    """XGBoost classifier supporting binary and multiclass attack classification."""

    def __init__(
        self,
        num_classes: int = 2,
        n_estimators: int = 250,
        max_depth: int = 8,
        learning_rate: float = 0.08,
        subsample: float = 0.85,
        colsample_bytree: float = 0.85,
        use_gpu: bool = True,
        random_state: int = 42,
    ) -> None:
        self.num_classes = num_classes
        self.n_estimators = n_estimators
        self.max_depth = max_depth
        self.learning_rate = learning_rate
        self.subsample = subsample
        self.colsample_bytree = colsample_bytree
        self.use_gpu = use_gpu
        self.random_state = random_state

        device = self._resolve_device(use_gpu)
        objective = "binary:logistic" if num_classes == 2 else "multi:softprob"
        eval_metric = "logloss" if num_classes == 2 else "mlogloss"

        kwargs: Dict[str, Any] = {
            "n_estimators": n_estimators,
            "max_depth": max_depth,
            "learning_rate": learning_rate,
            "subsample": subsample,
            "colsample_bytree": colsample_bytree,
            "objective": objective,
            "eval_metric": eval_metric,
            "tree_method": "hist",
            "device": device,
            "random_state": random_state,
            "n_jobs": -1,
            "early_stopping_rounds": 20,
        }
        if num_classes > 2:
            kwargs["num_class"] = num_classes

        self.model = XGBClassifier(**kwargs)
        self.feature_names_: List[str] = []
        self.class_names_: List[str] = []
        self.training_history_: Dict[str, Any] = {}

    @staticmethod
    def _resolve_device(use_gpu: bool) -> str:
        if not use_gpu:
            return "cpu"
        try:
            import torch

            return "cuda" if torch.cuda.is_available() else "cpu"
        except Exception:
            return "cpu"

    def fit(
        self,
        X_train: np.ndarray,
        y_train: np.ndarray,
        X_val: np.ndarray,
        y_val: np.ndarray,
        feature_names: Optional[List[str]] = None,
        class_names: Optional[List[str]] = None,
    ) -> "XGBoostIDSModel":
        self.feature_names_ = feature_names or [f"f_{i}" for i in range(X_train.shape[1])]
        self.class_names_ = class_names or [str(i) for i in range(self.num_classes)]

        sample_weights = compute_sample_weight(class_weight="balanced", y=y_train)
        # Cap extreme weights for stability on rare classes
        sample_weights = np.clip(sample_weights, 0.1, 25.0)

        try:
            self.model.fit(
                X_train,
                y_train,
                sample_weight=sample_weights,
                eval_set=[(X_train, y_train), (X_val, y_val)],
                verbose=False,
            )
        except Exception:
            # Fallback to CPU if CUDA device initialization fails
            self.model.set_params(device="cpu")
            self.model.fit(
                X_train,
                y_train,
                sample_weight=sample_weights,
                eval_set=[(X_train, y_train), (X_val, y_val)],
                verbose=False,
            )

        self.training_history_ = self.model.evals_result()
        return self

    def predict_proba(self, X: np.ndarray) -> np.ndarray:
        probs = self.model.predict_proba(X)
        if probs.ndim == 1:
            probs = np.column_stack([1.0 - probs, probs])
        return probs

    def predict(self, X: np.ndarray) -> np.ndarray:
        return np.argmax(self.predict_proba(X), axis=1)

    def feature_importance(self, top_k: int = 20) -> List[Dict[str, Any]]:
        importances = self.model.feature_importances_
        names = self.feature_names_ or [f"f_{i}" for i in range(len(importances))]
        pairs = sorted(zip(names, importances.tolist()), key=lambda x: x[1], reverse=True)
        return [{"feature": name, "importance": float(score)} for name, score in pairs[:top_k]]

    def save(self, directory: str | Path) -> Path:
        out_dir = Path(directory)
        out_dir.mkdir(parents=True, exist_ok=True)
        model_path = out_dir / "xgboost_model.joblib"
        joblib.dump(self, model_path)
        meta = {
            "model_type": "xgboost",
            "num_classes": self.num_classes,
            "class_names": self.class_names_,
            "num_features": len(self.feature_names_),
            "feature_names": self.feature_names_,
            "top_features": self.feature_importance(15),
        }
        (out_dir / "metadata.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
        return model_path

    @classmethod
    def load(cls, directory: str | Path) -> "XGBoostIDSModel":
        return joblib.load(Path(directory) / "xgboost_model.joblib")
