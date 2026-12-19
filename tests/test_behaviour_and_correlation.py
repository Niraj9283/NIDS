"""Tests for host behavioural baselines, contamination guard, freeze/rollback, campaigns, and temporal graph."""

from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from ai_engine.drift_detection import ADWINStreamMonitor, BehaviouralWindowAnalyzer


def test_host_baseline_insufficient_observations_contamination_and_freeze_rollback():
    beh = BehaviouralWindowAnalyzer(min_baseline_samples=5)
    t0 = time.time()

    # 1. Insufficient observations -> baseline_reliable is False
    for i in range(3):
        s = beh.record_flow(
            "10.10.0.5",
            "10.10.0.1",
            443,
            "TCP",
            {"Flow Packets/s": 100.0, "Flow Bytes/s": 2000.0, "Total Length of Fwd Packets": 500.0},
            suspicious=False,
            timestamp=t0 + i,
        )
    assert s["baseline_reliable"] is False
    assert s["lifecycle_stage"] == "INITIAL_OBSERVATION"

    # 2. Suspicious traffic must NOT contaminate trusted baseline
    beh.record_flow(
        "10.10.0.5",
        "198.51.100.99",
        4444,
        "TCP",
        {"Flow Packets/s": 50000.0, "Flow Bytes/s": 9_000_000.0, "Total Length of Fwd Packets": 500000.0},
        suspicious=True,
        timestamp=t0 + 4,
    )
    snap_after_susp = beh.host_summary("10.10.0.5", window_key="1m", now=t0 + 4)
    assert snap_after_susp["baseline_samples"] == 3
    assert snap_after_susp["baseline_pkt_rate"] == 100.0

    # 3. Complete min_baseline_samples -> baseline becomes reliable (ACTIVE_MONITORING)
    for i in range(3):
        beh.record_flow(
            "10.10.0.5",
            "10.10.0.1",
            443,
            "TCP",
            {"Flow Packets/s": 100.0, "Flow Bytes/s": 2000.0, "Total Length of Fwd Packets": 500.0},
            suspicious=False,
            timestamp=t0 + 5 + i,
        )
    ready = beh.host_summary("10.10.0.5", window_key="1m", now=t0 + 8)
    assert ready["baseline_reliable"] is True
    assert ready["lifecycle_stage"] == "ACTIVE_MONITORING"

    # 4. Sudden outbound traffic & port scanning & protocol change & connection failures
    for p in range(12):
        beh.record_flow(
            "10.10.0.5",
            f"10.10.1.{p + 1}",
            2000 + p,
            "UDP",
            {
                "Flow Packets/s": 2000.0,
                "Flow Bytes/s": 100_000.0,
                "Total Length of Fwd Packets": 50_000.0,
                "SYN Flag Count": 1.0,
                "RST Flag Count": 1.0,
                "ACK Flag Count": 0.0,
            },
            suspicious=True,
            timestamp=t0 + 10 + p * 0.1,
        )
    anomalous = beh.host_summary("10.10.0.5", window_key="1m", now=t0 + 12)
    flags_joined = " | ".join(anomalous["deviation_flags"])
    assert "Port scanning behaviour" in flags_joined
    assert "Repeated connection failures" in flags_joined
    assert "Unusual outbound communication" in flags_joined
    assert "Destination diversity increase" in flags_joined
    assert "Unusual protocol change" in flags_joined

    # 5. Freeze & Rollback
    fr = beh.freeze_baseline("10.10.0.5")
    assert fr["frozen"] is True
    rb = beh.rollback_baseline("10.10.0.5")
    assert rb["host_ip"] == "10.10.0.5"

    # 6. All 6 rolling windows work
    for wk in ("10s", "30s", "1m", "5m", "1h", "24h"):
        ov = beh.window_overview(wk, now=t0 + 12)
        assert ov["window"] == wk
        assert ov["total_flows"] >= 1


def test_adwin_drift_detection():
    mon = ADWINStreamMonitor(min_subwindow=15)
    for _ in range(30):
        mon.update("packet_rate", 0.1)
    sig = None
    for _ in range(30):
        res = mon.update("packet_rate", 0.9)
        if res is not None:
            sig = res
    assert sig is not None
    assert sig.drifted is True


def test_attack_campaign_correlation_false_correlation_and_topology(client, super_admin_headers):
    from backend.app.database import connection, models

    now = datetime.now(timezone.utc)
    db = connection.SessionLocal()
    try:
        # 1. Single isolated event -> must NOT produce a campaign (insufficient evidence / no false correlation)
        db.add(
            models.IntrusionLog(
                source_ip="192.0.2.50",
                destination_ip="10.0.0.99",
                protocol="TCP",
                destination_port=80,
                detection_category="KNOWN_ATTACK",
                prediction="Suspicious",
                attack_category="PortScan",
                confidence=0.80,
                uncertainty=0.20,
                anomaly_score=0.40,
                isolation_forest_score=0.40,
                risk_score=55,
                severity="MEDIUM",
                recommended_action="Monitor",
                detected_at=now - timedelta(minutes=5),
            )
        )
        db.commit()
    finally:
        db.close()

    empty_camp = client.get("/api/campaigns?window_minutes=60", headers=super_admin_headers)
    assert empty_camp.status_code == 200
    assert empty_camp.json()["total_campaigns"] == 0

    # 2. Multi-host reconnaissance + exploitation + inbound-then-outbound pivot
    db = connection.SessionLocal()
    try:
        # Recon then exploit from 198.51.100.40
        db.add(
            models.IntrusionLog(
                source_ip="198.51.100.40",
                destination_ip="10.0.0.15",
                protocol="TCP",
                destination_port=22,
                detection_category="KNOWN_ATTACK",
                prediction="Malicious",
                attack_category="PortScan",
                confidence=0.90,
                uncertainty=0.10,
                anomaly_score=0.60,
                isolation_forest_score=0.60,
                risk_score=70,
                severity="HIGH",
                recommended_action="Investigate",
                detected_at=now - timedelta(minutes=4),
            )
        )
        db.add(
            models.IntrusionLog(
                source_ip="198.51.100.40",
                destination_ip="10.0.0.15",
                protocol="TCP",
                destination_port=80,
                detection_category="KNOWN_ATTACK",
                prediction="Malicious",
                attack_category="DoS Hulk",
                confidence=0.95,
                uncertainty=0.05,
                anomaly_score=0.75,
                isolation_forest_score=0.70,
                risk_score=88,
                severity="CRITICAL",
                recommended_action="Block",
                detected_at=now - timedelta(minutes=2),
            )
        )
        # Victim 10.0.0.15 initiates suspicious outbound
        db.add(
            models.IntrusionLog(
                source_ip="10.0.0.15",
                destination_ip="203.0.113.200",
                protocol="TCP",
                destination_port=4444,
                detection_category="SUSPICIOUS_UNKNOWN",
                prediction="Suspicious",
                attack_category="Unknown Anomalous Traffic",
                confidence=0.50,
                uncertainty=0.50,
                anomaly_score=0.85,
                isolation_forest_score=0.80,
                risk_score=75,
                severity="HIGH",
                recommended_action="Investigate",
                detected_at=now - timedelta(minutes=1),
            )
        )
        db.commit()
    finally:
        db.close()

    camp_res = client.get("/api/campaigns?window_minutes=60", headers=super_admin_headers)
    assert camp_res.status_code == 200
    patterns = {c["pattern"] for c in camp_res.json()["campaigns"]}
    assert "RECON_THEN_EXPLOIT" in patterns
    assert "INBOUND_THEN_SUSPICIOUS_OUTBOUND" in patterns

    topo_res = client.get("/api/campaigns/topology?window_minutes=60", headers=super_admin_headers)
    assert topo_res.status_code == 200
    assert topo_res.json()["node_count"] >= 3
    assert topo_res.json()["edge_count"] >= 2

    # Baseline lifecycle endpoints
    ov_24h = client.get("/api/behaviour/overview?window=24h", headers=super_admin_headers)
    assert ov_24h.status_code == 200
    assert ov_24h.json()["selected_window"]["window"] == "24h"
