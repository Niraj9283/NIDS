"""Comprehensive tests for Unknown Threat Discovery Engine (novelty, clustering, LOFO, feedback)."""

from __future__ import annotations

import numpy as np
import pandas as pd

from ai_engine.unknown_threat_discovery import (
    NoveltyConfig,
    cluster_suspicious_flows,
    compute_novelty_score,
    run_unknown_attack_family_holdout_suite,
)


def test_novelty_scoring_distinguishes_benign_unusual_and_handles_noisy_inputs():
    # Benign unusual traffic (moderate AE only, low IForest/uncertainty/behaviour)
    benign_unusual = compute_novelty_score(
        ae_score=0.35,
        iforest_score=0.20,
        supervised_uncertainty=0.10,
        feature_dist_deviation=0.5,
        behaviour_deviation=0.0,
    )
    assert 0.0 <= benign_unusual["novelty_score"] < 45.0

    # Multi-signal novel suspicious activity
    novel_suspicious = compute_novelty_score(
        ae_score=0.90,
        iforest_score=0.85,
        supervised_uncertainty=0.75,
        feature_dist_deviation=4.0,
        behaviour_deviation=0.80,
        config=NoveltyConfig(),
    )
    assert novel_suspicious["novelty_score"] >= 70.0
    assert "not an automatic zero-day" in novel_suspicious["interpretation"]

    # Noisy / NaN / Inf inputs handled safely without exceptions or NaN output
    noisy = compute_novelty_score(float("nan"), float("inf"), float("-inf"), -5.0, float("nan"))
    assert noisy["novelty_score"] == 0.0


def test_clustering_edge_cases_empty_duplicates_incomplete_and_repeated():
    # 1. Empty traffic window
    empty_res = cluster_suspicious_flows([])
    assert empty_res["clusters"] == []
    assert empty_res["clustered_flow_count"] == 0

    # 2. Routine benign flows are excluded from clustering
    benign_only = [
        {"id": 1, "detection_category": "BENIGN", "novelty_score": 10.0, "anomaly_score": 0.1},
        {"id": 2, "detection_category": "BENIGN", "novelty_score": 15.0, "anomaly_score": 0.2},
    ]
    assert cluster_suspicious_flows(benign_only)["clusters"] == []

    # 3. Duplicate flows & incomplete features & repeated suspicious behaviour
    repeated = [
        {
            "id": 10 + i,
            "source_ip": "198.51.100.77",
            "destination_ip": "10.0.0.5",
            "destination_port": 4444,
            "protocol": "TCP",
            "detection_category": "SUSPICIOUS_UNKNOWN",
            "anomaly_score": 0.85,
            "isolation_forest_score": 0.80,
            "uncertainty": 0.65,
            "risk_score": 72,
            "novelty_score": 78.0,
            "detected_at": f"2026-12-19T10:00:0{i}+00:00",
        }
        for i in range(4)
    ]
    # Add incomplete/noisy record
    repeated.append(
        {
            "id": 99,
            "source_ip": "198.51.100.77",
            "destination_ip": "10.0.0.5",
            "destination_port": None,
            "protocol": "TCP",
            "detection_category": "REQUIRES_INVESTIGATION",
            "anomaly_score": 0.84,
            "novelty_score": 76.0,
        }
    )
    res = cluster_suspicious_flows(repeated, eps=1.0, min_samples=2)
    assert len(res["clusters"]) >= 1
    cl = res["clusters"][0]
    assert cl["flow_count"] >= 4
    assert "198.51.100.77" in cl["unique_source_ips"]
    assert len(cl["visualization"]) == cl["flow_count"]


def test_multi_family_lofo_holdout_experiment():
    rng = np.random.default_rng(7)
    cols = ["Destination Port", "Flow Duration", "Total Fwd Packets", "Flow Bytes/s", "SYN Flag Count", "ACK Flag Count"]
    rows = []
    labels = []
    for _ in range(40):
        rows.append({c: float(rng.uniform(0, 10)) for c in cols})
        labels.append("BENIGN")
    for _ in range(25):
        rows.append({c: float(rng.uniform(40, 60)) for c in cols})
        labels.append("DDoS")
    for _ in range(25):
        rows.append({c: float(rng.uniform(90, 120)) for c in cols})
        labels.append("PortScan")
    for _ in range(20):
        rows.append({c: float(rng.uniform(150, 180)) for c in cols})
        labels.append("Bot")

    df = pd.DataFrame(rows)
    df["__label__"] = labels
    suite = run_unknown_attack_family_holdout_suite(df, cols, ["PortScan", "Botnet", "DoS"])
    exps = {e["family"]: e for e in suite["experiments"]}
    assert exps["PortScan"]["status"] == "EVALUATED"
    assert exps["Botnet"]["status"] == "EVALUATED"
    assert exps["DoS"]["status"] == "SKIPPED"
    assert 0.0 <= exps["PortScan"]["unknown_attack_recall"] <= 1.0
    assert 0.0 <= exps["PortScan"]["benign_false_positive_rate"] <= 1.0


def test_unknown_threat_discovery_api_and_separate_feedback(client, super_admin_headers):
    from backend.app.database import connection, models

    # Seed suspicious IntrusionLog records + one benign record
    db = connection.SessionLocal()
    try:
        for i in range(3):
            db.add(
                models.IntrusionLog(
                    source_ip="203.0.113.88",
                    destination_ip="10.0.0.10",
                    protocol="TCP",
                    destination_port=9001,
                    detection_category="SUSPICIOUS_UNKNOWN",
                    prediction="Suspicious",
                    attack_category="Unknown Anomalous Traffic",
                    confidence=0.45,
                    uncertainty=0.55,
                    anomaly_score=0.82,
                    isolation_forest_score=0.78,
                    risk_score=68,
                    severity="HIGH",
                    recommended_action="Investigate",
                )
            )
        db.add(
            models.IntrusionLog(
                source_ip="10.0.0.20",
                destination_ip="10.0.0.1",
                protocol="TCP",
                destination_port=443,
                detection_category="BENIGN",
                prediction="Benign",
                attack_category="Benign",
                confidence=0.98,
                uncertainty=0.02,
                anomaly_score=0.05,
                isolation_forest_score=0.05,
                risk_score=5,
                severity="INFORMATIONAL",
                recommended_action="None",
            )
        )
        db.commit()
    finally:
        db.close()

    disc = client.post("/api/unknown-threats/discover", headers=super_admin_headers)
    assert disc.status_code == 200
    assert disc.json()["discovered_count"] >= 1
    cluster_id = disc.json()["clusters"][0]["id"]

    ov = client.get("/api/unknown-threats/overview", headers=super_admin_headers)
    assert ov.status_code == 200
    assert ov.json()["total_clusters"] >= 1

    det = client.get(f"/api/unknown-threats/clusters/{cluster_id}", headers=super_admin_headers)
    assert det.status_code == 200
    assert det.json()["flow_count"] == 3  # Benign flow was NOT clustered

    # Submit analyst feedback (stored separately; original IntrusionLog prediction remains untouched)
    fb = client.post(
        "/api/unknown-threats/feedback",
        json={"cluster_id": cluster_id, "label": "CONFIRMED_SUSPICIOUS", "notes": "Verified anomalous C2 beacon"},
        headers=super_admin_headers,
    )
    assert fb.status_code == 201
    assert fb.json()["label"] == "CONFIRMED_SUSPICIOUS"
