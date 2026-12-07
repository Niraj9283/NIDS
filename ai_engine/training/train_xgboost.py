"""Training module for XGBoost IDS classifier."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List

import numpy as np

from ai_engine.evaluation.evaluate import evaluate_supervised_model
from ai_engine.models.xgboost.model import XGBoostIDSModel


def train_xgboost_model(
    X_train: np.ndarray,
    y_train: np.ndarray,
    X_val: np.ndarray,
    y_val: np.ndarray,
    X_test: np.ndarray,
    y_test: np.ndarray,
    feature_names: List[str],
    class_names: List[str],
    save_dir: str | Path = "saved_models/xgboost",
    use_gpu: bool = True,
    n_estimators: int = 250,
    max_depth: int = 8,
) -> Dict[str, Any]:
    """Train, save, and evaluate the XGBoost classifier."""
    model = XGBoostIDSModel(
        num_classes=len(class_names),
        n_estimators=n_estimators,
        max_depth=max_depth,
        use_gpu=use_gpu,
    )
    model.fit(
        X_train,
        y_train,
        X_val,
        y_val,
        feature_names=feature_names,
        class_names=class_names,
    )
    model.save(save_dir)
    benign_idx = class_names.index("BENIGN") if "BENIGN" in class_names else 0
    eval_result = evaluate_supervised_model(
        model_name="xgboost",
        model=model,
        X_test=X_test,
        y_test=y_test,
        class_names=class_names,
        benign_index=benign_idx,
        extra_info={"top_features": model.feature_importance(15)},
    )
    return {"model": model, "evaluation": eval_result}
