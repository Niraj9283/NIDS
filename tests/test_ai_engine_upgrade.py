"""Tests for unified model interface, schema validation, calibration, LSTM grouping, LOFO, and model registry."""

from __future__ import annotations

import numpy as np
import pandas as pd
import pytest

from ai_engine.calibration import (
    TemperatureScaler,
    compute_brier_score,
    compute_expected_calibration_error,
)
from ai_engine.evaluation.cross_dataset import (
    check_dataset_availability,
    run_leave_one_family_out_evaluation,
)
from ai_engine.feature_extraction.network_features import CIC_FLOW_FEATURES
from ai_engine.hybrid_detection import hybrid_engine
from ai_engine.models.base import infer_unified
from ai_engine.models.lstm.model import HostSequenceBuffer, build_host_grouped_sequences
from ai_engine.preprocessing.pipeline import SentinelXPreprocessingPipeline
from ai_engine.risk_scoring import calculate_hybrid_risk
from backend.app.services.model_manager import model_manager


def test_unified_model_interface_and_corrupted_model_handling():
    X = np.zeros((1, 10), dtype=np.float32)
    unavail = infer_unified("xgboost", None, X, ["BENIGN", "DDoS"])
    assert unavail.model_available is False
    assert unavail.predicted_class == "UNAVAILABLE"
    assert unavail.confidence_score == 0.0
    assert unavail.error is not None

    class _BrokenModel:
        def predict_proba(self, _x):
            raise RuntimeError("Corrupted weights")

    broken = infer_unified("ft_transformer", _BrokenModel(), X, ["BENIGN", "DDoS"])
    assert broken.model_available is False
    assert broken.predicted_class == "ERROR"
    assert broken.confidence_score == 0.0


def test_preprocessing_schema_validation_rejects_incompatible_input():
    df_train = pd.DataFrame([{col: float(i + r) for i, col in enumerate(CIC_FLOW_FEATURES)} for r in range(10)])
    y_train = pd.Series(["BENIGN"] * 5 + ["DDoS"] * 5)
    pipe = SentinelXPreprocessingPipeline()
    pipe.fit(df_train, y_train)

    assert pipe.metadata()["schema_version"] == "cic_flow_v1"
    with pytest.raises(ValueError, match="Incompatible feature schema"):
        pipe.validate_input(pd.DataFrame([{"unknown_col": 1.0}]))


def test_calibration_metrics_and_temperature_scaler():
    y_true = np.array([0, 0, 0, 1, 1, 1])
    y_prob = np.array([0.1, 0.2, 0.3, 0.7, 0.8, 0.9])
    cal = compute_expected_calibration_error(y_true, y_prob, n_bins=5)
    assert 0.0 <= cal["ece"] <= 1.0
    assert 0.0 <= cal["brier_score"] <= 1.0
    assert len(cal["reliability_diagram"]) == 5
    assert compute_brier_score(y_true, y_prob) == pytest.approx(cal["brier_score"], rel=1e-5)

    probs_2d = np.column_stack([1.0 - y_prob, y_prob])
    ts = TemperatureScaler().fit(probs_2d, y_true)
    calibrated = ts.calibrate(probs_2d)
    assert calibrated.shape == (6, 2)
    assert np.allclose(calibrated.sum(axis=1), 1.0)


def test_hybrid_six_decision_states():
    # 1. MODEL_UNAVAILABLE
    out_unavail = hybrid_engine.infer({}, None, {}, {})
    assert out_unavail["detection_category"] == "MODEL_UNAVAILABLE"

    # 2. INSUFFICIENT_DATA
    df_train = pd.DataFrame([{col: float(i + r + 1) for i, col in enumerate(CIC_FLOW_FEATURES)} for r in range(8)])
    pipe = SentinelXPreprocessingPipeline().fit(df_train, pd.Series(["BENIGN"] * 4 + ["DDoS"] * 4))

    class _DummySup:
        def predict_proba(self, x):
            return np.array([[0.9, 0.1]] * len(x))

    out_insuff = hybrid_engine.infer({"Destination Port": 80.0}, pipe, {"xgboost": _DummySup()}, {"xgboost": 1.0})
    assert out_insuff["detection_category"] == "INSUFFICIENT_DATA"

    # 3-6. BENIGN, KNOWN_ATTACK, SUSPICIOUS_UNKNOWN, REQUIRES_INVESTIGATION
    _, _, cat_benign, _ = calculate_hybrid_risk("BENIGN", 0.95, 0.05, 0.1, 0.1)
    assert cat_benign == "BENIGN"
    _, _, cat_known, _ = calculate_hybrid_risk("DDoS", 0.92, 0.92, 0.2, 0.2)
    assert cat_known == "KNOWN_ATTACK"
    _, _, cat_unk, _ = calculate_hybrid_risk("BENIGN", 0.85, 0.15, 0.80, 0.75)
    assert cat_unk == "SUSPICIOUS_UNKNOWN"
    _, _, cat_inv, _ = calculate_hybrid_risk("DDoS", 0.45, 0.45, 0.2, 0.2, uncertainty=0.55)
    assert cat_inv == "REQUIRES_INVESTIGATION"


def test_host_grouped_lstm_sequences_and_streaming_buffer():
    X = np.arange(10 * 4, dtype=np.float32).reshape(10, 4)
    y = np.arange(10, dtype=np.int64)
    hosts = np.array(["h1", "h2", "h1", "h1", "h2", "h1", "h1", "h1", "h1", "h1"])
    ts = np.array([2.0, 1.0, 1.0, 3.0, 2.0, 4.0, 5.0, 6.0, 7.0, 8.0])
    X_seq, y_seq, inc = build_host_grouped_sequences(X, y, host_ids=hosts, timestamps=ts, seq_len=4)
    assert X_seq.shape[1:] == (4, 4)
    assert len(X_seq) == len(y_seq) == len(inc)
    # h1 has 8 flows -> 5 complete sequences; h2 has 2 flows -> 1 incomplete sequence at the end
    assert inc[-1] == True  # noqa: E712
    assert inc[0] == False  # noqa: E712

    buf = HostSequenceBuffer(seq_len=8)
    seq1, is_inc1 = buf.push_and_build("10.0.0.5", np.ones(4, dtype=np.float32))
    assert seq1.shape == (1, 8, 4)
    assert is_inc1 is True


def test_domain_generalisation_and_dataset_availability():
    avail = check_dataset_availability(".")
    assert "CIC-IDS2017" in avail
    assert "UNSW-NB15" in avail
    assert "NSL-KDD" in avail

    rng = np.random.default_rng(42)
    cols = ["Destination Port", "Flow Duration", "Total Fwd Packets", "Flow Bytes/s", "SYN Flag Count", "ACK Flag Count"]
    rows = []
    labels = []
    for _ in range(30):
        rows.append({c: float(rng.uniform(0, 10)) for c in cols})
        labels.append("BENIGN")
    for _ in range(20):
        rows.append({c: float(rng.uniform(50, 100)) for c in cols})
        labels.append("DDoS")
    for _ in range(20):
        rows.append({c: float(rng.uniform(100, 150)) for c in cols})
        labels.append("PortScan")
    df = pd.DataFrame(rows)
    df["__label__"] = labels
    res = run_leave_one_family_out_evaluation(df, cols, held_out_family="PortScan")
    assert res["evaluation_type"] == "leave_one_attack_family_out"
    assert res["held_out_family"] == "PortScan"
    assert "metrics" in res


def test_model_registry_approval_and_rollback(client, super_admin_headers):
    # Sync baseline v1.0.0 versions first
    vers0 = client.get("/api/models/versions?model_name=xgboost", headers=super_admin_headers)
    assert vers0.status_code == 200
    assert len(vers0.json()["items"]) >= 1

    from backend.app.database import connection

    db = connection.SessionLocal()
    try:
        v_cand = model_manager.stage_candidate_version(
            db, model_name="xgboost", version_tag="v2.0.0-rc1", dataset_name="CIC-IDS2017", training_samples=5000
        )
        assert v_cand.is_active is False
        assert v_cand.status == "CANDIDATE"
        cand_id = v_cand.id
    finally:
        db.close()

    vers = client.get("/api/models/versions?model_name=xgboost", headers=super_admin_headers)
    assert vers.status_code == 200
    assert any(v["version_tag"] == "v2.0.0-rc1" and v["is_active"] is False for v in vers.json()["items"])

    app_res = client.post(f"/api/models/xgboost/approve/{cand_id}", headers=super_admin_headers)
    assert app_res.status_code == 200
    assert app_res.json()["is_active"] is True
    assert app_res.json()["status"] == "ACTIVE"

    rb_res = client.post("/api/models/xgboost/rollback", headers=super_admin_headers)
    assert rb_res.status_code == 200
    assert rb_res.json()["is_active"] is True
    assert rb_res.json()["id"] != cand_id
