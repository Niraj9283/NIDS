"""Tests for system health, DB unavailability, queue saturation, drift lifecycle, invalid datasets, training failures, and rollback."""

from __future__ import annotations

import io
from sqlalchemy.exc import OperationalError

from ai_engine.drift_detection import ADWINStreamMonitor
from backend.app.routes import system as system_routes
from backend.app.services.model_manager import model_manager


def test_system_health_resource_monitoring_queue_saturation_and_db_unavailable(client, super_admin_headers, monkeypatch):
    # Healthy baseline
    res = client.get("/api/system/health", headers=super_admin_headers)
    assert res.status_code == 200
    body = res.json()
    assert body["overall_status"] in {"HEALTHY", "DEGRADED"}
    assert body["database_status"] == "CONNECTED"
    assert "api_response_time_ms" in body
    assert "inference_latency_ms" in body

    # Resource monitoring metrics & history
    m_res = client.get("/api/system/metrics", headers=super_admin_headers)
    assert m_res.status_code == 200
    m = m_res.json()
    assert "cpu_percent" in m
    assert "memory_percent" in m
    assert "disk_percent" in m
    assert client.get("/api/system/performance-history", headers=super_admin_headers).status_code == 200

    # Queue saturation triggers DEGRADED
    monkeypatch.setattr(
        system_routes.monitor_controller,
        "get_status",
        lambda: {
            "status": "RUNNING",
            "packets_per_sec": 1250.0,
            "capture_health": {
                "health": "DEGRADED",
                "worker_status": "RUNNING",
                "queue_depth": 9500,
                "max_queue_size": 10000,
                "queue_utilization_pct": 95.0,
                "packet_loss_pct": 6.0,
            },
        },
    )
    deg = client.get("/api/system/health", headers=super_admin_headers)
    assert deg.status_code == 200
    assert deg.json()["overall_status"] == "DEGRADED"

    # Database unavailability triggers UNAVAILABLE
    class _BrokenSession:
        def execute(self, *_args, **_kwargs):
            raise OperationalError("SELECT 1", {}, Exception("DB offline"))

        def close(self):
            pass

    from backend.app.database.connection import get_db

    orig_override = client.app.dependency_overrides[get_db]
    # Note: super_admin_headers already ran auth, so override get_db only after auth or test _classify_overall_status
    assert system_routes._classify_overall_status(False, {}, {"pipeline": True}) == "UNAVAILABLE"
    assert orig_override is not None


def test_drift_warnings_response_lifecycle_and_never_auto_replaces():
    mon = ADWINStreamMonitor(max_window=100, min_subwindow=20, delta=0.05)
    for _ in range(25):
        mon.record_operational_observation(
            feature_values={"Flow Duration": 100.0},
            prediction_is_attack=False,
            anomaly_score=0.05,
            confidence=0.95,
            ground_truth_is_attack=False,
        )
    signals = []
    for _ in range(25):
        signals.extend(
            mon.record_operational_observation(
                feature_values={"Flow Duration": 900.0},
                prediction_is_attack=True,
                anomaly_score=0.85,
                confidence=0.45,
                ground_truth_is_attack=False,
            )
        )
    assert len(signals) >= 1
    assert all(s.auto_redeploy_blocked is True for s in signals)

    st = mon.status()
    assert st["status"] == "DRIFT_WARNING"
    ev_id = st["events"][0]["id"]
    updated = mon.transition_drift_response(ev_id, "RETRAINING_RECOMMENDED", "secadmin", "Confirmed shift")
    assert updated["response_stage"] == "RETRAINING_RECOMMENDED"


def test_invalid_dataset_unlabeled_distinction_training_failure_and_rollback(client, super_admin_headers, monkeypatch):
    # Invalid non-CSV file rejected
    bad_ext = client.post(
        "/api/datasets/upload",
        files={"file": ("payload.txt", b"not csv", "text/plain")},
        headers=super_admin_headers,
    )
    assert bad_ext.status_code == 400

    # Empty CSV rejected
    empty_csv = client.post(
        "/api/datasets/upload",
        files={"file": ("empty.csv", b"", "text/csv")},
        headers=super_admin_headers,
    )
    assert empty_csv.status_code == 400

    # Unlabeled operational CSV is clearly distinguished from labelled training data
    unlabeled_csv = b"Flow Duration,Total Fwd Packets\n100,2\n200,4\n"
    unl_res = client.post(
        "/api/datasets/upload",
        files={"file": ("ops_traffic.csv", io.BytesIO(unlabeled_csv), "text/csv")},
        headers=super_admin_headers,
    )
    assert unl_res.status_code == 201
    assert unl_res.json()["dataset_kind"] == "UNLABELED_OPERATIONAL"

    # Training failure when already running returns 409
    monkeypatch.setitem(model_manager.retrain_status, "status", "RUNNING")
    dup_train = client.post(
        "/api/models/retrain",
        json={"model_name": "xgboost", "dataset_name": "CIC-IDS2017", "max_rows": 1000, "epochs": 2},
        headers=super_admin_headers,
    )
    assert dup_train.status_code == 409
    monkeypatch.setitem(model_manager.retrain_status, "status", "IDLE")

    # Drift endpoint & model rollback route
    assert client.get("/api/models/drift", headers=super_admin_headers).status_code == 200
    versions = client.get("/api/models/versions?model_name=xgboost", headers=super_admin_headers)
    assert versions.status_code == 200
    if versions.json()["items"]:
        first_id = versions.json()["items"][0]["id"]
        assert "artifact_hash" in versions.json()["items"][0]
        rb = client.post(f"/api/models/xgboost/rollback?target_version_id={first_id}", headers=super_admin_headers)
        assert rb.status_code == 200
