"""Training module for Isolation Forest unsupervised anomaly detector."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List

import numpy as np

from ai_engine.evaluation.confusion_matrix import build_confusion_matrix_payload
from ai_engine.evaluation.metrics import compute_classification_metrics, measure_inference_latency
from ai_engine.models.isolation_forest.model import IsolationForestAnomalyModel


def train_isolation_forest_model(
    X_train: np.ndarray,
    y_train_binary: np.ndarray,
    X_val: np.ndarray,
    y_val_binary: np.ndarray,
    X_test: np.ndarray,
    y_test_binary: np.ndarray,
    feature_names: List[str],
    save_dir: str | Path = "saved_models/isolation_forest",
    n_estimators: int = 200,
) -> Dict[str, Any]:
    """Train Isolation Forest on benign training flows, calibrate on val, evaluate on test."""
    X_train_benign = X_train[y_train_binary == 0]
    if len(X_train_benign) == 0:
        raise ValueError("No benign samples available for Isolation Forest training.")

    model = IsolationForestAnomalyModel(n_estimators=n_estimators, max_samples=min(4096, len(X_train_benign)))
    model.fit(
        X_train_benign=X_train_benign,
        X_val=X_val,
        y_val_binary=y_val_binary,
        feature_names=feature_names,
    )
    model.save(save_dir)

    scores = model.anomaly_score(X_test)
    preds = model.predict(X_test)
    metrics = compute_classification_metrics(
        y_true=y_test_binary,
        y_pred=preds,
        y_prob=scores,
        benign_index=0,
        class_names=["Benign", "Anomaly"],
    )
    cm = build_confusion_matrix_payload(y_test_binary, preds, class_names=["Benign", "Anomaly"])
    latency = measure_inference_latency(model.anomaly_score, X_test)
    eval_result = {
        "model_name": "isolation_forest",
        "metrics": metrics,
        "confusion_matrix": cm,
        "inference_latency": latency,
        "details": {
            "calibrated_threshold": model.threshold_,
            "calibration_info": model.calibration_info_,
        },
    }
    return {"model": model, "evaluation": eval_result}


def main() -> None:
    """Train Isolation Forest independently using saved preprocessing pipeline and processed dataset."""
    import json
    from ai_engine.preprocessing.adapters import create_leakage_resistant_splits, load_processed_dataset
    from ai_engine.preprocessing.pipeline import SentinelXPreprocessingPipeline

    root = Path(".").resolve()
    saved_dir = root / "saved_models"
    pipe = SentinelXPreprocessingPipeline.load(saved_dir / "preprocessing_pipeline.joblib")
    data_path = root / "datasets" / "processed" / "cic_ids2017_clean.pkl"
    df = load_processed_dataset(data_path)
    train_df, val_df, test_df = create_leakage_resistant_splits(
        df, label_col="__label__", val_ratio=0.15, test_ratio=0.15, random_state=42, max_total_rows=150_000
    )
    feature_cols = [c for c in df.columns if not c.startswith("__")]
    X_train = pipe.transform_features(train_df[feature_cols])
    _, y_train_bin = pipe.transform_labels(train_df["__label__"])
    X_val = pipe.transform_features(val_df[feature_cols])
    _, y_val_bin = pipe.transform_labels(val_df["__label__"])
    X_test = pipe.transform_features(test_df[feature_cols])
    _, y_test_bin = pipe.transform_labels(test_df["__label__"])

    res = train_isolation_forest_model(
        X_train, y_train_bin, X_val, y_val_bin, X_test, y_test_bin,
        feature_names=pipe.selected_feature_names_,
        save_dir=saved_dir / "isolation_forest",
    )
    eval_path = saved_dir / "evaluation_report.json"
    if eval_path.exists():
        report = json.loads(eval_path.read_text(encoding="utf-8"))
        report.setdefault("models", {})["isolation_forest"] = res["evaluation"]
        eval_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(res["evaluation"]["metrics"], indent=2))


if __name__ == "__main__":
    main()
