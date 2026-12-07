"""Tests for Incident creation, notes, timeline, closure, MITRE ATT&CK mapping, and Unknown Threats."""

from __future__ import annotations

from ai_engine.drift_detection import ADWINStreamMonitor, BehaviouralWindowAnalyzer
from ai_engine.explainability.mitre_mapper import map_detection_to_mitre
from ai_engine.models.isolation_forest.model import IsolationForestAnomalyModel
import numpy as np


def test_isolation_forest_and_mitre_and_drift():
    rng = np.random.default_rng(12)
    X_benign = rng.normal(0.0, 0.5, size=(120, 10)).astype(np.float32)
    X_val = np.vstack([rng.normal(0.0, 0.5, size=(40, 10)), rng.normal(4.0, 0.5, size=(20, 10))]).astype(np.float32)
    y_val = np.array([0] * 40 + [1] * 20)

    iforest = IsolationForestAnomalyModel(n_estimators=50)
    iforest.fit(X_benign, X_val, y_val)
    scores = iforest.anomaly_score(X_val)
    assert scores.shape == (60,)
    assert float(scores[45:].mean()) > float(scores[:35].mean())

    # MITRE returns empty for BENIGN
    assert map_detection_to_mitre("BENIGN", "Benign", {}, [], []) == []
    # MITRE maps T1046 when evidence supports PortScan
    mitre = map_detection_to_mitre(
        "KNOWN_ATTACK",
        "PortScan",
        {"SYN Flag Count": 2.0, "RST Flag Count": 2.0, "Destination Port": 22.0},
        ["Short Probe Port Scan Pattern"],
        [],
    )
    assert any(m["technique_id"] == "T1046" for m in mitre)

    # ADWIN drift detection triggers on clear shift
    adwin = ADWINStreamMonitor(max_window=100, min_subwindow=20, delta=0.05)
    signals = []
    for _ in range(30):
        s = adwin.update("anomaly", 0.1)
        if s:
            signals.append(s)
    for _ in range(30):
        s = adwin.update("anomaly", 0.9)
        if s:
            signals.append(s)
    assert len(signals) >= 1

    # Behavioural window analyzer tracks ports and spikes
    beh = BehaviouralWindowAnalyzer()
    for p in range(12):
        beh.record_flow("10.0.0.55", "10.0.0.1", 1000 + p, "TCP", {"Flow Packets/s": 100.0, "SYN Flag Count": 1.0, "RST Flag Count": 1.0, "ACK Flag Count": 0.0}, True)
    summary = beh.host_summary("10.0.0.55", "1m")
    assert summary["unique_destination_ports"] == 12
    assert len(summary["deviation_flags"]) >= 1


def test_incident_lifecycle_and_new_routes(client):
    reg = client.post(
        "/api/auth/register",
        json={
            "username": "incadmin",
            "email": "incadmin@example.com",
            "full_name": "Incident Admin",
            "password": "AdminPassword123",
        },
    )
    assert reg.status_code == 201
    headers = {"Authorization": f"Bearer {reg.json()['access_token']}"}

    # Create manual incident
    cr = client.post(
        "/api/incidents",
        json={
            "title": "Suspected Port Sweep",
            "summary": "Multiple SYN/RST probes observed",
            "severity": "HIGH",
            "primary_source_ip": "198.51.100.22",
        },
        headers=headers,
    )
    assert cr.status_code == 201
    inc_id = cr.json()["id"]

    # Add note
    note_res = client.post(
        f"/api/incidents/{inc_id}/notes",
        json={"note": "Confirmed host scanning ports 22, 80, 443"},
        headers=headers,
    )
    assert note_res.status_code == 201

    # Update status
    upd = client.patch(
        f"/api/incidents/{inc_id}",
        json={"status": "INVESTIGATING"},
        headers=headers,
    )
    assert upd.status_code == 200
    assert upd.json()["status"] == "INVESTIGATING"

    # Close incident
    cls = client.post(
        f"/api/incidents/{inc_id}/close",
        json={"resolution_summary": "Contained source host and verified logs."},
        headers=headers,
    )
    assert cls.status_code == 200
    assert cls.json()["status"] == "CLOSED"
    assert len(cls.json()["notes"]) == 1
    assert len(cls.json()["timeline"]) >= 3

    # Verify new endpoints respond cleanly
    assert client.get("/api/system/health", headers=headers).status_code == 200
    assert client.get("/api/system/metrics", headers=headers).status_code == 200
    assert client.get("/api/system/logs", headers=headers).status_code == 200
    assert client.get("/api/behaviour/overview", headers=headers).status_code == 200
    assert client.get("/api/analytics/mitre", headers=headers).status_code == 200
    assert client.get("/api/detection/unknown-threats", headers=headers).status_code == 200
    assert client.get("/api/datasets", headers=headers).status_code == 200
    assert client.get("/api/threat-intelligence/status", headers=headers).status_code == 200
    assert client.get("/api/prevention/status", headers=headers).status_code == 200
