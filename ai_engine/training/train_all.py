"""Unified SentinelX training, profiling, evaluation, and cross-day validation script."""

from __future__ import annotations

import argparse
import json
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

import numpy as np
import pandas as pd

from ai_engine.evaluation.cross_dataset import (
    run_cross_dataset_canonical_evaluation,
    run_cross_day_cic2017_evaluation,
)
from ai_engine.evaluation.evaluate import save_evaluation_report
from ai_engine.explainability.shap_explainer import ShapFeatureExplainer
from ai_engine.preprocessing.adapters import (
    ADAPTER_REGISTRY,
    build_processed_parquet,
    create_leakage_resistant_splits,
    generate_synthetic_sample_dataset,
    get_adapter,
    load_processed_dataset,
)
from ai_engine.preprocessing.pipeline import SentinelXPreprocessingPipeline
from ai_engine.training.train_autoencoder import train_autoencoder_model
from ai_engine.training.train_ft_transformer import train_ft_transformer_model
from ai_engine.training.train_isolation_forest import train_isolation_forest_model
from ai_engine.training.train_lstm import train_lstm_model
from ai_engine.training.train_xgboost import train_xgboost_model


def profile_all_datasets(project_root: Path) -> Dict[str, Any]:
    """Profile all supported datasets (recording unavailable ones cleanly)."""
    profiles: Dict[str, Any] = {}
    for name in ADAPTER_REGISTRY:
        adapter = get_adapter(name, project_root=project_root)
        prof = adapter.profile(chunksize=100_000)
        profiles[name] = asdict(prof)
    return profiles


def run_full_pipeline(
    project_root: str | Path = ".",
    dataset_name: str = "CIC-IDS2017",
    max_total_rows: Optional[int] = 250_000,
    epochs: int = 12,
    skip_profile: bool = False,
) -> Dict[str, Any]:
    root = Path(project_root).resolve()
    saved_dir = root / "saved_models"
    saved_dir.mkdir(parents=True, exist_ok=True)

    # Generate clearly labelled synthetic test fixture
    generate_synthetic_sample_dataset(root)

    # 1. Profile datasets
    print("[1/7] Profiling datasets...", flush=True)
    profile_path = saved_dir / "dataset_profile.json"
    if not skip_profile or not profile_path.exists():
        profiles = profile_all_datasets(root)
        profile_path.write_text(json.dumps(profiles, indent=2), encoding="utf-8")
    else:
        profiles = json.loads(profile_path.read_text(encoding="utf-8"))

    # 2. Build cleaned processed dataset if missing
    print("[2/7] Building/loading deduplicated processed dataset...", flush=True)
    stem = dataset_name.lower().replace("-", "_")
    parquet_path = root / "datasets" / "processed" / f"{stem}_clean.parquet"
    pickle_path = root / "datasets" / "processed" / f"{stem}_clean.pkl"
    if parquet_path.exists():
        data_path = parquet_path
    elif pickle_path.exists():
        data_path = pickle_path
    else:
        data_path = build_processed_parquet(dataset_name=dataset_name, project_root=root)

    df = load_processed_dataset(data_path)
    print(f"Loaded {len(df):,} deduplicated rows.", flush=True)

    # 3. Leakage-resistant stratified split (deduplicated before splitting)
    print("[3/7] Creating leakage-resistant stratified train/val/test splits...", flush=True)
    train_df, val_df, test_df = create_leakage_resistant_splits(
        df,
        label_col="__label__",
        val_ratio=0.15,
        test_ratio=0.15,
        random_state=42,
        max_total_rows=max_total_rows,
    )

    feature_cols = [c for c in df.columns if not c.startswith("__")]

    # 4. Fit preprocessing ONLY on train_df
    print(f"[4/7] Fitting preprocessing on train ({len(train_df):,}), transforming val ({len(val_df):,}) & test ({len(test_df):,})...", flush=True)
    pipeline = SentinelXPreprocessingPipeline(
        dataset_name=dataset_name,
        scaling_method="robust",
        variance_threshold=0.0,
        use_family_labels=False,
    )
    X_train, y_train, y_train_bin = pipeline.fit_transform(train_df[feature_cols], train_df["__label__"])
    X_val = pipeline.transform_features(val_df[feature_cols])
    y_val, y_val_bin = pipeline.transform_labels(val_df["__label__"])
    X_test = pipeline.transform_features(test_df[feature_cols])
    y_test, y_test_bin = pipeline.transform_labels(test_df["__label__"])

    # Filter out any unseen label (-1) safely if ultra-rare edge case occurs
    val_valid = y_val >= 0
    test_valid = y_test >= 0
    X_val, y_val, y_val_bin, val_df = X_val[val_valid], y_val[val_valid], y_val_bin[val_valid], val_df.iloc[val_valid]
    X_test, y_test, y_test_bin, test_df = X_test[test_valid], y_test[test_valid], y_test_bin[test_valid], test_df.iloc[test_valid]

    pipeline.save(saved_dir / "preprocessing_pipeline.joblib")

    class_names = pipeline.label_encoder.classes_
    selected_features = pipeline.selected_feature_names_

    # Group IDs for LSTM ordered sequence construction
    def _encode_groups(frame: pd.DataFrame) -> np.ndarray:
        if "__source_file__" in frame.columns:
            codes, _ = pd.factorize(frame["__source_file__"])
            return codes.astype(np.int64)
        return np.zeros(len(frame), dtype=np.int64)

    train_groups = _encode_groups(train_df)
    val_groups = _encode_groups(val_df)
    test_groups = _encode_groups(test_df)

    # 5. Train all 4 models individually
    print(f"[5/7] Training XGBoost, FT-Transformer, LSTM, Autoencoder on {len(selected_features)} features and {len(class_names)} classes...", flush=True)
    xgb_res = train_xgboost_model(
        X_train, y_train, X_val, y_val, X_test, y_test,
        feature_names=selected_features,
        class_names=class_names,
        save_dir=saved_dir / "xgboost",
    )
    print("  -> XGBoost done:", xgb_res["evaluation"]["metrics"]["accuracy"], flush=True)
    ft_res = train_ft_transformer_model(
        X_train, y_train, X_val, y_val, X_test, y_test,
        feature_names=selected_features,
        class_names=class_names,
        save_dir=saved_dir / "ft_transformer",
        epochs=epochs,
    )
    print("  -> FT-Transformer done:", ft_res["evaluation"]["metrics"]["accuracy"], flush=True)
    lstm_res = train_lstm_model(
        X_train, y_train, X_val, y_val, X_test, y_test,
        feature_names=selected_features,
        class_names=class_names,
        train_groups=train_groups,
        val_groups=val_groups,
        test_groups=test_groups,
        save_dir=saved_dir / "lstm",
        epochs=epochs,
    )
    print("  -> LSTM done:", lstm_res["evaluation"]["metrics"]["accuracy"], flush=True)
    ae_res = train_autoencoder_model(
        X_train, y_train_bin, X_val, y_val_bin, X_test, y_test_bin,
        feature_names=selected_features,
        save_dir=saved_dir / "autoencoder",
        epochs=max(epochs, 15),
    )
    print("  -> Autoencoder done:", ae_res["evaluation"]["metrics"]["accuracy"], flush=True)

    if_res = train_isolation_forest_model(
        X_train, y_train_bin, X_val, y_val_bin, X_test, y_test_bin,
        feature_names=selected_features,
        save_dir=saved_dir / "isolation_forest",
    )
    print("  -> Isolation Forest done:", if_res["evaluation"]["metrics"]["accuracy"], flush=True)

    # Global SHAP importance from XGBoost
    print("[6/7] Computing global SHAP attributions & independent cross-day/cross-dataset evaluation...", flush=True)
    shap_exp = ShapFeatureExplainer(xgb_res["model"], selected_features)
    global_shap = shap_exp.global_importance(X_test[:500], top_k=15)

    # 6. Cross-day / Cross-dataset independent evaluation
    cross_day = None
    if "__source_file__" in df.columns:
        source_files = sorted(df["__source_file__"].unique().tolist())
        if len(source_files) >= 4:
            # Train on Monday-Wednesday, evaluate on Thursday-Friday
            mon_wed = [f for f in source_files if any(d in f for d in ("Monday", "Tuesday", "Wednesday"))]
            thu_fri = [f for f in source_files if any(d in f for d in ("Thursday", "Friday"))]
            if mon_wed and thu_fri:
                cross_day = run_cross_day_cic2017_evaluation(
                    data_path, train_files=mon_wed, test_files=thu_fri
                )

    cross_dataset = run_cross_dataset_canonical_evaluation(
        source_dataset=dataset_name,
        target_datasets=["CSE-CIC-IDS2018", "UNSW-NB15", "NSL-KDD"],
        project_root=root,
    )

    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "dataset": dataset_name,
        "preprocessing": pipeline.metadata(),
        "splits": {
            "train_rows": int(len(X_train)),
            "val_rows": int(len(X_val)),
            "test_rows": int(len(X_test)),
        },
        "models": {
            "xgboost": xgb_res["evaluation"],
            "ft_transformer": ft_res["evaluation"],
            "lstm": lstm_res["evaluation"],
            "autoencoder": ae_res["evaluation"],
            "isolation_forest": if_res["evaluation"],
        },
        "global_shap_importance": global_shap,
        "cross_day_evaluation": cross_day,
        "cross_dataset_evaluation": cross_dataset,
    }
    save_evaluation_report(report, saved_dir / "evaluation_report.json")
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description="Train and evaluate SentinelX AI models.")
    parser.add_argument("--dataset", default="CIC-IDS2017")
    parser.add_argument("--max-rows", type=int, default=250_000, help="0 for all deduplicated rows")
    parser.add_argument("--epochs", type=int, default=12)
    parser.add_argument("--skip-profile", action="store_true")
    args = parser.parse_args()

    max_rows = None if args.max_rows <= 0 else args.max_rows
    report = run_full_pipeline(
        project_root=".",
        dataset_name=args.dataset,
        max_total_rows=max_rows,
        epochs=args.epochs,
        skip_profile=args.skip_profile,
    )
    print(json.dumps({k: v["metrics"] for k, v in report["models"].items()}, indent=2))


if __name__ == "__main__":
    main()
