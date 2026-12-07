"""Training module for sequential LSTM IDS classifier."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional

import numpy as np

from ai_engine.evaluation.evaluate import evaluate_supervised_model
from ai_engine.models.lstm.model import LSTMIDSModel, build_ordered_sequences


def train_lstm_model(
    X_train: np.ndarray,
    y_train: np.ndarray,
    X_val: np.ndarray,
    y_val: np.ndarray,
    X_test: np.ndarray,
    y_test: np.ndarray,
    feature_names: List[str],
    class_names: List[str],
    train_groups: Optional[np.ndarray] = None,
    val_groups: Optional[np.ndarray] = None,
    test_groups: Optional[np.ndarray] = None,
    seq_len: int = 8,
    stride: int = 2,
    save_dir: str | Path = "saved_models/lstm",
    use_gpu: bool = True,
    epochs: int = 12,
    batch_size: int = 256,
) -> Dict[str, Any]:
    """Build ordered flow sequences respecting file boundaries, then train and evaluate LSTM."""
    X_tr_seq, y_tr_seq = build_ordered_sequences(
        X_train, y_train, seq_len=seq_len, stride=stride, group_ids=train_groups
    )
    X_va_seq, y_va_seq = build_ordered_sequences(
        X_val, y_val, seq_len=seq_len, stride=stride, group_ids=val_groups
    )
    X_te_seq, y_te_seq = build_ordered_sequences(
        X_test, y_test, seq_len=seq_len, stride=1, group_ids=test_groups
    )

    model = LSTMIDSModel(
        num_features=X_train.shape[1],
        num_classes=len(class_names),
        seq_len=seq_len,
        hidden_dim=96,
        num_layers=2,
        dropout=0.25,
        epochs=epochs,
        batch_size=batch_size,
        patience=3,
        use_gpu=use_gpu,
    )
    model.fit(
        X_tr_seq,
        y_tr_seq,
        X_va_seq,
        y_va_seq,
        feature_names=feature_names,
        class_names=class_names,
        checkpoint_dir=save_dir,
    )
    model.save(save_dir)
    benign_idx = class_names.index("BENIGN") if "BENIGN" in class_names else 0
    eval_result = evaluate_supervised_model(
        model_name="lstm",
        model=model,
        X_test=X_te_seq,
        y_test=y_te_seq,
        class_names=class_names,
        benign_index=benign_idx,
        extra_info={
            "device": str(model.device),
            "seq_len": seq_len,
            "train_sequences": int(len(X_tr_seq)),
            "test_sequences": int(len(X_te_seq)),
            "history": model.history_,
        },
    )
    return {"model": model, "evaluation": eval_result}
