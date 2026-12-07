"""Training module for Autoencoder anomaly detection model."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List

import numpy as np

from ai_engine.evaluation.evaluate import evaluate_autoencoder_model
from ai_engine.models.autoencoder.model import AutoencoderAnomalyModel


def train_autoencoder_model(
    X_train: np.ndarray,
    y_train_binary: np.ndarray,
    X_val: np.ndarray,
    y_val_binary: np.ndarray,
    X_test: np.ndarray,
    y_test_binary: np.ndarray,
    feature_names: List[str],
    save_dir: str | Path = "saved_models/autoencoder",
    use_gpu: bool = True,
    epochs: int = 20,
    batch_size: int = 512,
) -> Dict[str, Any]:
    """Train Autoencoder solely on normal traffic, calibrate threshold on val, evaluate on test."""
    X_train_benign = X_train[y_train_binary == 0]
    if len(X_train_benign) == 0:
        raise ValueError("No benign samples found in training set for Autoencoder training.")

    model = AutoencoderAnomalyModel(
        input_dim=X_train.shape[1],
        latent_dim=16,
        dropout=0.1,
        epochs=epochs,
        batch_size=batch_size,
        patience=4,
        use_gpu=use_gpu,
    )
    model.fit(
        X_train_benign=X_train_benign,
        X_val=X_val,
        y_val_binary=y_val_binary,
        feature_names=feature_names,
        checkpoint_dir=save_dir,
    )
    model.save(save_dir)
    eval_result = evaluate_autoencoder_model(
        model=model,
        X_test=X_test,
        y_test_binary=y_test_binary,
    )
    return {"model": model, "evaluation": eval_result}
