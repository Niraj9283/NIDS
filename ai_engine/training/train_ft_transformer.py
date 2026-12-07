"""Training module for FT-Transformer IDS classifier."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List

import numpy as np

from ai_engine.evaluation.evaluate import evaluate_supervised_model
from ai_engine.models.ft_transformer.model import FTTransformerIDSModel


def train_ft_transformer_model(
    X_train: np.ndarray,
    y_train: np.ndarray,
    X_val: np.ndarray,
    y_val: np.ndarray,
    X_test: np.ndarray,
    y_test: np.ndarray,
    feature_names: List[str],
    class_names: List[str],
    save_dir: str | Path = "saved_models/ft_transformer",
    use_gpu: bool = True,
    epochs: int = 12,
    batch_size: int = 512,
) -> Dict[str, Any]:
    """Train, checkpoint, save, and evaluate the FT-Transformer model."""
    model = FTTransformerIDSModel(
        num_features=X_train.shape[1],
        num_classes=len(class_names),
        d_token=48,
        n_layers=2,
        n_heads=4,
        dropout=0.15,
        epochs=epochs,
        batch_size=batch_size,
        patience=3,
        use_gpu=use_gpu,
    )
    model.fit(
        X_train,
        y_train,
        X_val,
        y_val,
        feature_names=feature_names,
        class_names=class_names,
        checkpoint_dir=save_dir,
    )
    model.save(save_dir)
    benign_idx = class_names.index("BENIGN") if "BENIGN" in class_names else 0
    eval_result = evaluate_supervised_model(
        model_name="ft_transformer",
        model=model,
        X_test=X_test,
        y_test=y_test,
        class_names=class_names,
        benign_index=benign_idx,
        extra_info={
            "device": str(model.device),
            "history": model.history_,
            "architecture": {
                "d_token": model.d_token,
                "n_layers": model.n_layers,
                "n_heads": model.n_heads,
            },
        },
    )
    return {"model": model, "evaluation": eval_result}
