"""Independent cross-dataset and cross-day domain-shift evaluation."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

import numpy as np
import pandas as pd

from ai_engine.evaluation.metrics import compute_classification_metrics
from ai_engine.feature_extraction.feature_mapping import map_to_canonical
from ai_engine.models.xgboost.model import XGBoostIDSModel
from ai_engine.preprocessing.adapters import ADAPTER_REGISTRY, get_adapter, load_processed_dataset
from ai_engine.preprocessing.encoding import map_attack_family
from ai_engine.preprocessing.pipeline import SentinelXPreprocessingPipeline


def check_dataset_availability(project_root: str | Path = ".") -> Dict[str, Dict[str, Any]]:
    """Report actual on-disk availability for all 4 supported datasets without simulating missing ones."""
    root = Path(project_root).resolve()
    out: Dict[str, Dict[str, Any]] = {}
    for name in ADAPTER_REGISTRY:
        adapter = get_adapter(name, project_root=root)
        files = adapter.discover_files()
        out[name] = {
            "available": len(files) > 0,
            "file_count": len(files),
            "status": "AVAILABLE" if files else "UNAVAILABLE",
        }
    return out


def run_leave_one_family_out_evaluation(
    df: pd.DataFrame,
    feature_cols: List[str],
    held_out_family: str,
    label_col: str = "__label__",
) -> Dict[str, Any]:
    """Train on benign + all attack families except `held_out_family`, and test on benign + `held_out_family`."""
    families = df[label_col].astype(str).map(map_attack_family)
    held_mask = families == held_out_family
    benign_mask = families == "Benign"
    if int(held_mask.sum()) == 0:
        raise ValueError(f"Attack family '{held_out_family}' not present in dataset.")

    train_df = df[~held_mask].copy()
    test_df = df[held_mask | benign_mask].copy()

    pipe = SentinelXPreprocessingPipeline(dataset_name=f"lofo-{held_out_family}")
    pipe.fit(train_df[feature_cols], train_df[label_col])
    X_train = pipe.transform_features(train_df[feature_cols])
    _, y_train_bin = pipe.transform_labels(train_df[label_col])
    X_test = pipe.transform_features(test_df[feature_cols])
    _, y_test_bin = pipe.transform_labels(test_df[label_col])

    n_val = max(1, int(0.15 * len(X_train)))
    xgb = XGBoostIDSModel(num_classes=2, n_estimators=80, max_depth=5)
    xgb.fit(
        X_train[:-n_val],
        y_train_bin[:-n_val],
        X_train[-n_val:],
        y_train_bin[-n_val:],
        feature_names=pipe.selected_feature_names_,
        class_names=["Benign", "Attack"],
    )
    probs = xgb.predict_proba(X_test)
    preds = np.argmax(probs, axis=1)
    metrics = compute_classification_metrics(
        y_true=y_test_bin,
        y_pred=preds,
        y_prob=probs,
        benign_index=0,
        class_names=["Benign", "Attack"],
    )
    return {
        "evaluation_type": "leave_one_attack_family_out",
        "held_out_family": held_out_family,
        "train_samples": int(len(X_train)),
        "test_samples": int(len(X_test)),
        "metrics": metrics,
        "evaluated_at": datetime.now(timezone.utc).isoformat(),
    }


def run_cross_day_cic2017_evaluation(
    processed_parquet: str | Path,
    train_files: List[str],
    test_files: List[str],
    max_train_rows: int = 120_000,
    max_test_rows: int = 80_000,
) -> Dict[str, Any]:
    """Evaluate domain generalization by training on selected capture days and testing on unseen days.

    Tests genuine out-of-day generalization (e.g., Monday-Wednesday vs Thursday/Friday attacks)
    using binary attack detection and canonical features.
    """
    df = load_processed_dataset(processed_parquet)
    if "__source_file__" not in df.columns:
        raise ValueError("Processed parquet does not contain __source_file__ metadata.")

    train_df = df[df["__source_file__"].isin(train_files)].copy()
    test_df = df[df["__source_file__"].isin(test_files)].copy()
    if len(train_df) == 0 or len(test_df) == 0:
        raise ValueError("Insufficient rows in specified train_files/test_files for cross-day evaluation.")

    if len(train_df) > max_train_rows:
        train_df = train_df.sample(n=max_train_rows, random_state=42)
    if len(test_df) > max_test_rows:
        test_df = test_df.sample(n=max_test_rows, random_state=42)

    feature_cols = [c for c in df.columns if not c.startswith("__")]
    pipe = SentinelXPreprocessingPipeline(dataset_name="CIC-IDS2017-cross-day", use_family_labels=False)
    pipe.fit(train_df[feature_cols], train_df["__label__"])

    X_train = pipe.transform_features(train_df[feature_cols])
    _, y_train_bin = pipe.transform_labels(train_df["__label__"])
    X_test = pipe.transform_features(test_df[feature_cols])
    _, y_test_bin = pipe.transform_labels(test_df["__label__"])

    # Validation split from train_df only (15%)
    n_val = max(1, int(0.15 * len(X_train)))
    X_tr, y_tr = X_train[:-n_val], y_train_bin[:-n_val]
    X_va, y_va = X_train[-n_val:], y_train_bin[-n_val:]

    xgb = XGBoostIDSModel(num_classes=2, n_estimators=150, max_depth=6)
    xgb.fit(X_tr, y_tr, X_va, y_va, feature_names=pipe.selected_feature_names_, class_names=["Benign", "Attack"])
    probs = xgb.predict_proba(X_test)
    preds = np.argmax(probs, axis=1)
    metrics = compute_classification_metrics(
        y_true=y_test_bin,
        y_pred=preds,
        y_prob=probs,
        benign_index=0,
        class_names=["Benign", "Attack"],
    )
    return {
        "evaluation_type": "cross_day_domain_shift",
        "train_files": train_files,
        "test_files": test_files,
        "train_samples": int(len(X_tr)),
        "test_samples": int(len(X_test)),
        "metrics": metrics,
        "evaluated_at": datetime.now(timezone.utc).isoformat(),
    }


def run_cross_dataset_canonical_evaluation(
    source_dataset: str,
    target_datasets: List[str],
    project_root: str | Path = ".",
    max_rows_per_dataset: int = 60_000,
) -> Dict[str, Any]:
    """Train on source_dataset using canonical features and evaluate independently on target_datasets."""
    root = Path(project_root).resolve()
    src_adapter = get_adapter(source_dataset, project_root=root)
    src_files = src_adapter.discover_files()
    if not src_files:
        return {
            "status": "skipped",
            "reason": f"Source dataset {source_dataset} files not available on disk.",
        }

    # Load bounded canonical sample from source
    src_chunks = []
    src_labels = []
    rows_loaded = 0
    for _, chunk in src_adapter.iter_raw_chunks(chunksize=50_000):
        X_raw, y_raw, _ = src_adapter.extract_features_and_label(chunk)
        X_canon, src_map_report = map_to_canonical(X_raw, source_dataset)
        src_chunks.append(X_canon)
        src_labels.append(y_raw.map(map_attack_family))
        rows_loaded += len(chunk)
        if rows_loaded >= max_rows_per_dataset:
            break

    X_src_df = pd.concat(src_chunks, ignore_index=True).iloc[:max_rows_per_dataset]
    y_src_ser = pd.concat(src_labels, ignore_index=True).iloc[:max_rows_per_dataset]

    pipe = SentinelXPreprocessingPipeline(dataset_name=f"{source_dataset}-canonical")
    pipe.fit(X_src_df, y_src_ser)
    X_src = pipe.transform_features(X_src_df)
    _, y_src_bin = pipe.transform_labels(y_src_ser)

    n_val = max(1, int(0.15 * len(X_src)))
    model = XGBoostIDSModel(num_classes=2, n_estimators=120, max_depth=6)
    model.fit(
        X_src[:-n_val],
        y_src_bin[:-n_val],
        X_src[-n_val:],
        y_src_bin[-n_val:],
        feature_names=pipe.selected_feature_names_,
        class_names=["Benign", "Attack"],
    )

    results: Dict[str, Any] = {
        "source_dataset": source_dataset,
        "canonical_features_used": pipe.selected_feature_names_,
        "source_mapping": {
            "mapped": src_map_report.mapped_features,
            "unavailable": src_map_report.unavailable_features,
        },
        "targets": {},
    }

    for tgt in target_datasets:
        if tgt not in ADAPTER_REGISTRY:
            continue
        tgt_adapter = get_adapter(tgt, project_root=root)
        if not tgt_adapter.discover_files():
            results["targets"][tgt] = {
                "status": "not_available_on_disk",
                "reason": f"No raw files in datasets/raw/{tgt}/",
            }
            continue

        tgt_chunks = []
        tgt_labels = []
        t_rows = 0
        for _, chunk in tgt_adapter.iter_raw_chunks(chunksize=50_000):
            X_raw, y_raw, _ = tgt_adapter.extract_features_and_label(chunk)
            X_canon, tgt_map_report = map_to_canonical(X_raw, tgt)
            tgt_chunks.append(X_canon)
            tgt_labels.append(y_raw.map(map_attack_family))
            t_rows += len(chunk)
            if t_rows >= max_rows_per_dataset:
                break

        X_tgt_df = pd.concat(tgt_chunks, ignore_index=True).iloc[:max_rows_per_dataset]
        y_tgt_ser = pd.concat(tgt_labels, ignore_index=True).iloc[:max_rows_per_dataset]
        X_tgt = pipe.transform_features(X_tgt_df)
        _, y_tgt_bin = pipe.transform_labels(y_tgt_ser)

        probs = model.predict_proba(X_tgt)
        preds = np.argmax(probs, axis=1)
        metrics = compute_classification_metrics(
            y_true=y_tgt_bin,
            y_pred=preds,
            y_prob=probs,
            benign_index=0,
            class_names=["Benign", "Attack"],
        )
        results["targets"][tgt] = {
            "status": "evaluated",
            "samples": int(len(X_tgt)),
            "mapped_features": tgt_map_report.mapped_features,
            "unavailable_features": tgt_map_report.unavailable_features,
            "metrics": metrics,
        }

    return results
