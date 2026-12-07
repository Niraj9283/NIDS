"""Tests for dataset adapters, cleaning, canonical mapping, and leakage-free preprocessing."""

from __future__ import annotations

import numpy as np
import pandas as pd

from ai_engine.feature_extraction.feature_mapping import map_to_canonical
from ai_engine.feature_extraction.network_features import CANONICAL_FEATURE_NAMES, CIC_FLOW_FEATURES
from ai_engine.preprocessing.adapters import (
    CICIDS2017Adapter,
    CSECICIDS2018Adapter,
    NSLKDDAdapter,
    UNSWNB15Adapter,
    create_leakage_resistant_splits,
)
from ai_engine.preprocessing.clean_data import clean_numeric_chunk, deduplicate_columns, normalize_label_text
from ai_engine.preprocessing.pipeline import SentinelXPreprocessingPipeline


def test_column_deduplication_and_label_normalization():
    df = pd.DataFrame(
        [[80, 100, 40, 40, "Web Attack \ufffd Brute Force"], [443, 200, 20, 20, "BENIGN"]],
        columns=[" Destination Port", "Flow Duration", "Fwd Header Length", " Fwd Header Length ", " Label"],
    )
    dedup, dropped = deduplicate_columns(df)
    assert dropped == ["Fwd Header Length"]
    assert list(dedup.columns) == ["Destination Port", "Flow Duration", "Fwd Header Length", "Label"]
    assert normalize_label_text(dedup["Label"].iloc[0]) == "Web Attack - Brute Force"


def test_clean_numeric_chunk_handles_inf_and_duplicates():
    df = pd.DataFrame(
        {
            "Destination Port": [80, 80, 443],
            "Flow Bytes/s": [np.inf, np.inf, 1200.5],
            "Label": ["DDoS", "DDoS", "BENIGN"],
        }
    )
    cleaned, stats = clean_numeric_chunk(df, ["Destination Port", "Flow Bytes/s"], "Label", drop_duplicates=True)
    assert stats.inf_values_replaced == 2
    assert stats.duplicate_rows_removed == 1
    assert len(cleaned) == 2
    assert np.isnan(cleaned["Flow Bytes/s"].iloc[0])


def test_canonical_mapping_does_not_fabricate_missing_features():
    unsw_df = pd.DataFrame(
        {
            "dur": [2.5],
            "spkts": [10],
            "dpkts": [5],
            "sbytes": [1000],
            "dbytes": [500],
            "rate": [6.0],
            "smean": [100.0],
            "dmean": [100.0],
            "sinpkt": [12.0],
            "dinpkt": [20.0],
        }
    )
    canon, report = map_to_canonical(unsw_df, "UNSW-NB15")
    assert list(canon.columns) == CANONICAL_FEATURE_NAMES
    # Explicit unit conversion check: 2.5 seconds == 2,500,000 microseconds
    assert canon["flow_duration_us"].iloc[0] == 2_500_000.0
    # Unmeasured TCP flags remain NaN, never fabricated as 0
    assert np.isnan(canon["syn_flag_count"].iloc[0])
    assert "syn_flag_count" in report.unavailable_features


def test_pipeline_no_data_leakage_and_constant_drop():
    train_df = pd.DataFrame(
        {
            "f1": [1.0, 2.0, 3.0, 4.0, 5.0],
            "f_const": [0.0, 0.0, 0.0, 0.0, 0.0],
        }
    )
    y_train = pd.Series(["BENIGN", "BENIGN", "DDoS", "DDoS", "BENIGN"])
    # Test set has extreme values that must NOT influence train scaler or selector
    test_df = pd.DataFrame(
        {
            "f1": [10000.0, 20000.0],
            "f_const": [999.0, 888.0],
        }
    )

    pipe = SentinelXPreprocessingPipeline()
    X_tr, y_tr, y_tr_bin = pipe.fit_transform(train_df, y_train)
    assert "f_const" not in pipe.selected_feature_names_
    assert X_tr.shape == (5, 1)
    assert set(y_tr_bin.tolist()) == {0, 1}

    X_te = pipe.transform_features(test_df)
    assert X_te.shape == (2, 1)
    # Clipped to train upper quantile (5.0), proving test did not shift bounds
    assert np.allclose(X_te[0, 0], X_te[1, 0])


def test_leakage_resistant_splits_prevent_duplicate_leakage():
    rng = np.random.default_rng(7)
    rows = []
    for i in range(40):
        rows.append(
            {
                "f1": float(i),
                "f2": float(rng.normal()),
                "__label__": "BENIGN" if i < 25 else "DDoS",
            }
        )
    # Add exact duplicate rows
    rows.append(rows[0].copy())
    rows.append(rows[30].copy())
    df = pd.DataFrame(rows)

    tr, va, te = create_leakage_resistant_splits(df, label_col="__label__")
    assert len(tr) + len(va) + len(te) == 40
    # Zero overlap of f1 across splits
    assert set(tr["f1"]).isdisjoint(set(te["f1"]))
    assert set(va["f1"]).isdisjoint(set(te["f1"]))


def test_all_four_adapters_extract_cleanly():
    # CIC-IDS2017
    cic17 = pd.DataFrame([{c: 1.0 for c in CIC_FLOW_FEATURES} | {"Label": "PortScan"}])
    X17, y17, _ = CICIDS2017Adapter(".").extract_features_and_label(cic17)
    assert len(X17.columns) == len(CIC_FLOW_FEATURES)
    assert y17.iloc[0] == "PortScan"

    # CSE-CIC-IDS2018
    cic18 = pd.DataFrame([{"Dst Port": 80, "Flow Duration": 500, "Tot Fwd Pkts": 3, "Label": "DoS attacks-Hulk"}])
    X18, y18, _ = CSECICIDS2018Adapter(".").extract_features_and_label(cic18)
    assert "Destination Port" in X18.columns
    assert y18.iloc[0] == "DoS attacks-Hulk"

    # UNSW-NB15
    unsw = pd.DataFrame([{"dur": 0.5, "spkts": 4, "dpkts": 2, "attack_cat": "Exploits", "label": 1}])
    Xu, yu, _ = UNSWNB15Adapter(".").extract_features_and_label(unsw)
    assert "dur" in Xu.columns
    assert yu.iloc[0] == "Exploits"

    # NSL-KDD
    nsl_row = {col: 1 for col in ["duration", "src_bytes", "dst_bytes"]}
    nsl_row.update({"protocol_type": "tcp", "service": "http", "flag": "SF", "label": "neptune", "difficulty": 10})
    Xnsl, ynsl, _ = NSLKDDAdapter(".").extract_features_and_label(pd.DataFrame([nsl_row]))
    assert "duration" in Xnsl.columns
    assert ynsl.iloc[0] == "neptune"
