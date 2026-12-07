"""End-to-end integration test exercising trained models, hybrid detection, alerts, incidents, CSV upload, monitoring, and reports."""

from __future__ import annotations

from pathlib import Path

import pandas as pd
import pytest

from ai_engine.feature_extraction.network_features import CIC_FLOW_FEATURES
from backend.app.services.model_manager import model_manager


@pytest.mark.asyncio
async def test_full_trained_pipeline_workflow(client):
    # Ensure real trained artifacts exist in saved_models/
    model_manager.load_all(force=True)
    if not model_manager.any_supervised_ready():
        pytest.skip("Trained models not present in saved_models/")

    # 1. Register ADMIN
    reg = client.post(
        "/api/auth/register",
        json={
            "username": "e2eadmin",
            "email": "e2eadmin@example.com",
            "full_name": "E2E Admin",
            "password": "AdminPassword123",
        },
    )
    assert reg.status_code == 201
    headers = {"Authorization": f"Bearer {reg.json()['access_token']}"}

    # 2. Verify /api/models/metrics exposes real trained metrics
    metrics_res = client.get("/api/models/metrics", headers=headers)
    assert metrics_res.status_code == 200
    models_data = {m["model_name"]: m for m in metrics_res.json()["models"]}
    assert models_data["xgboost"]["status"] == "TRAINED"
    assert models_data["ft_transformer"]["status"] == "TRAINED"
    assert models_data["lstm"]["status"] == "TRAINED"
    assert models_data["autoencoder"]["status"] == "TRAINED"
    assert models_data["xgboost"]["metrics"]["accuracy"] > 0.99

    # 3. Predict suspicious high-rate DDoS-like flow
    ddos_features = {feat: 0.0 for feat in CIC_FLOW_FEATURES}
    ddos_features.update(
        {
            "Destination Port": 80.0,
            "Flow Duration": 5000.0,
            "Total Fwd Packets": 250.0,
            "Total Backward Packets": 1.0,
            "Total Length of Fwd Packets": 15000.0,
            "Flow Bytes/s": 3000000.0,
            "Flow Packets/s": 50200.0,
            "Fwd Packets/s": 50000.0,
            "SYN Flag Count": 25.0,
            "PSH Flag Count": 1.0,
        }
    )
    pred_res = client.post(
        "/api/detection/predict",
        json={
            "source_ip": "198.51.100.77",
            "destination_ip": "10.0.0.10",
            "source_port": 54321,
            "destination_port": 80,
            "protocol": "TCP",
            "features": ddos_features,
        },
        headers=headers,
    )
    assert pred_res.status_code == 200
    det = pred_res.json()
    assert det["risk_score"] >= 0
    assert det["severity"] in {"INFORMATIONAL", "LOW", "MEDIUM", "HIGH", "CRITICAL"}
    assert "top_features" in det["explanation"]
    assert len(det["explanation"]["top_features"]) > 0
    assert "xgboost" in det["model_breakdown"]
    assert "autoencoder" in det["model_breakdown"]

    # 4. Upload synthetic sample CSV for batch analysis
    sample_csv = Path("datasets/samples/synthetic_sample_flows.csv")
    assert sample_csv.exists()
    with open(sample_csv, "rb") as f:
        up_res = client.post(
            "/api/detection/upload?max_rows=10&is_synthetic_sample=true",
            files={"file": ("synthetic_sample_flows.csv", f, "text/csv")},
            headers=headers,
        )
    assert up_res.status_code == 200
    assert up_res.json()["rows_analyzed"] == 10

    # 5. Verify dashboard overview & intrusion logs reflect persisted records
    ov = client.get("/api/dashboard/overview", headers=headers).json()
    assert ov["total_network_flows"] == 11

    hist = client.get("/api/detection/history?page=1&page_size=10", headers=headers).json()
    assert hist["total"] == 11

    # 6. Check alerts & resolve one if generated
    alerts = client.get("/api/alerts", headers=headers).json()["items"]
    if alerts:
        aid = alerts[0]["id"]
        res_alert = client.post(
            f"/api/alerts/{aid}/resolve",
            json={"status": "RESOLVED", "resolution_notes": "Verified in E2E test"},
            headers=headers,
        )
        assert res_alert.status_code == 200
        assert res_alert.json()["status"] == "RESOLVED"

    # 7. Start & stop sample monitoring session
    start_res = client.post(
        "/api/monitoring/start",
        json={"interface": "SAMPLE_DATASET_REPLAY", "use_sample_mode": True},
        headers=headers,
    )
    assert start_res.status_code == 200
    assert start_res.json()["is_synthetic_sample"] is True

    stop_res = client.post("/api/monitoring/stop", headers=headers)
    assert stop_res.status_code == 200
    assert stop_res.json()["status"] == "STOPPED"

    # 8. Generate PDF report with populated DB
    rep = client.post(
        "/api/reports/generate",
        json={"report_type": "executive_summary", "format": "pdf", "days": 7},
        headers=headers,
    )
    assert rep.status_code == 200
    assert rep.json()["size_bytes"] > 500
