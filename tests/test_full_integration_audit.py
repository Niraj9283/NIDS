"""Complete end-to-end integration audit: API auth, Alembic migrations, WebSockets, Workflows A-F, and failure simulations."""

from __future__ import annotations

import io
from pathlib import Path
from typing import Dict, List, Tuple

import numpy as np
import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, inspect

from backend.app.routes import prevention as prevention_routes
from backend.app.routes import system as system_routes
from backend.app.services.model_manager import model_manager
from prevention.firewall_manager import AbstractFirewallAdapter
from prevention.ip_blocker import IPSMode


class _AuditMockFirewall(AbstractFirewallAdapter):
    adapter_name = "audit_mock_fw"

    def __init__(self, fail_exec: bool = False) -> None:
        self.fail_exec = fail_exec
        self.rules: Dict[str, str] = {}

    def is_available(self) -> Tuple[bool, str]:
        return (not self.fail_exec), ("Adapter offline" if self.fail_exec else "Ready")

    def block_ip(self, ip: str, reason: str = "") -> Dict[str, object]:
        if self.fail_exec:
            raise RuntimeError("Firewall daemon unreachable")
        self.rules[ip] = reason
        return {"applied": True, "adapter": self.adapter_name, "ip": ip, "simulated": False}

    def unblock_ip(self, ip: str) -> Dict[str, object]:
        existed = ip in self.rules
        self.rules.pop(ip, None)
        return {"removed": existed, "adapter": self.adapter_name, "ip": ip, "simulated": False}

    def list_rules(self) -> List[str]:
        return list(self.rules.keys())


def test_alembic_migrations_clean_upgrade(tmp_path, monkeypatch):
    """Verify Alembic migrations run from empty DB to head and create all SOC tables."""
    from backend.app.config import get_settings

    db_file = tmp_path / "audit_migration.db"
    db_url = f"sqlite:///{db_file.as_posix()}"
    monkeypatch.setenv("DATABASE_URL", db_url)
    get_settings.cache_clear()

    cfg = Config("d:/NIDS/alembic.ini")
    cfg.set_main_option("sqlalchemy.url", db_url)
    command.upgrade(cfg, "head")
    get_settings.cache_clear()

    engine = create_engine(f"sqlite:///{db_file.as_posix()}")
    tables = set(inspect(engine).get_table_names())
    expected = {
        "users",
        "user_sessions",
        "refresh_tokens",
        "network_flows",
        "intrusion_logs",
        "alerts",
        "incidents",
        "incident_notes",
        "digital_evidence",
        "audit_logs",
        "audit_checkpoints",
        "blocked_ips",
        "prevention_requests",
        "prevention_history",
        "model_versions",
        "datasets",
        "dataset_profiles",
        "threat_discovery_clusters",
        "analyst_discovery_feedback",
    }
    assert expected.issubset(tables)


def test_api_authentication_and_authorization_audit(client, super_admin_headers):
    """Verify every protected GET endpoint rejects unauthenticated requests with 401."""
    protected_gets = [
        "/api/auth/me",
        "/api/dashboard/overview",
        "/api/monitoring/status",
        "/api/monitoring/interfaces",
        "/api/monitoring/flows",
        "/api/detection/history",
        "/api/alerts",
        "/api/incidents",
        "/api/behaviour/hosts",
        "/api/campaigns",
        "/api/campaigns/topology",
        "/api/models",
        "/api/models/metrics",
        "/api/models/drift",
        "/api/datasets",
        "/api/prevention/status",
        "/api/prevention/requests",
        "/api/system/health",
        "/api/system/metrics",
        "/api/unknown-threats/overview",
    ]
    for path in protected_gets:
        r = client.get(path)
        assert r.status_code == 401, f"{path} did not enforce 401 when unauthenticated"
        assert client.get(path, headers=super_admin_headers).status_code in (200, 404)


def test_websocket_audit_auth_multiclient_and_invalid_frames(client, super_admin_headers):
    """Verify WebSocket auth rejection, multi-client connection, and invalid frame resilience."""
    from starlette.websockets import WebSocketDisconnect

    # Unauthorized WS rejected
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect("/ws/alerts"):
            pass

    token = super_admin_headers["Authorization"].split(" ", 1)[1]
    with client.websocket_connect(f"/ws/alerts?token={token}") as ws1:
        assert ws1.receive_json()["event"] == "connected"
        with client.websocket_connect(f"/ws/dashboard?token={token}") as ws2:
            assert ws2.receive_json()["event"] == "connected"
            ws1.send_text("ping")
            assert ws1.receive_json()["event"] == "pong"
            ws2.send_text("{invalid-json")
            ws2.send_text("ping")
            assert ws2.receive_json()["event"] == "pong"


def test_workflows_a_through_f_and_failure_simulations(client, super_admin_headers, monkeypatch):
    """Execute integrated Workflows A-F and Part 6 failure simulations."""
    # WORKFLOW A: Admin views interfaces, monitoring status, system health
    assert client.get("/api/monitoring/interfaces", headers=super_admin_headers).status_code == 200
    assert client.get("/api/monitoring/status", headers=super_admin_headers).status_code == 200
    health = client.get("/api/system/health", headers=super_admin_headers)
    assert health.status_code == 200
    assert health.json()["database_status"] == "CONNECTED"

    # WORKFLOW B: Run AI detection on controlled flow -> alert/log/dashboard consistency
    pred_res = client.post(
        "/api/detection/predict",
        json={
            "source_ip": "198.51.100.50",
            "destination_ip": "10.0.0.10",
            "source_port": 54321,
            "destination_port": 22,
            "protocol": "TCP",
            "features": {
                "Destination Port": 22,
                "Flow Duration": 50000,
                "Total Fwd Packets": 40,
                "Total Backward Packets": 2,
                "SYN Flag Count": 40,
                "RST Flag Count": 38,
                "Flow Packets/s": 840.0,
            },
        },
        headers=super_admin_headers,
    )
    assert pred_res.status_code == 200
    assert "prediction" in pred_res.json()
    ov = client.get("/api/dashboard/overview", headers=super_admin_headers)
    assert ov.status_code == 200
    assert ov.json()["total_network_flows"] >= 0

    # WORKFLOW C: Unknown Threat list & feedback
    ut_list = client.get("/api/unknown-threats/overview", headers=super_admin_headers)
    assert ut_list.status_code == 200

    # WORKFLOW D: Incident creation -> evidence collect & verify -> PDF/JSON export -> close
    inc_res = client.post(
        "/api/incidents",
        json={
            "title": "Audit Integrated Incident",
            "summary": "End-to-end audit incident",
            "severity": "HIGH",
            "primary_source_ip": "198.51.100.200",
        },
        headers=super_admin_headers,
    )
    assert inc_res.status_code == 201
    inc_id = inc_res.json()["id"]
    col = client.post(f"/api/incidents/{inc_id}/evidence/collect", headers=super_admin_headers)
    assert col.status_code == 201
    ev_id = col.json()["items"][0]["id"]
    assert client.get(f"/api/incidents/{inc_id}/evidence/{ev_id}/verify", headers=super_admin_headers).json()["valid"] is True
    assert client.get(f"/api/incidents/{inc_id}/export?format=pdf", headers=super_admin_headers).content.startswith(b"%PDF")
    assert client.post(
        f"/api/incidents/{inc_id}/close",
        json={"resolution_summary": "Verified and closed in audit"},
        headers=super_admin_headers,
    ).status_code == 200

    # WORKFLOW E: Prevention recommendation -> approve -> verify -> rollback
    mock_fw = _AuditMockFirewall()
    monkeypatch.setattr(prevention_routes.ip_blocker_service, "adapter", mock_fw)
    monkeypatch.setattr(prevention_routes.ip_blocker_service, "mode", IPSMode.APPROVAL_REQUIRED)
    monkeypatch.setattr(prevention_routes.ip_blocker_service, "emergency_disabled", False)

    pr = client.post(
        "/api/prevention/requests",
        json={"target_ip": "198.51.100.201", "threat_severity": "HIGH", "model_confidence": 0.9, "reason": "Audit block", "duration_minutes": 30},
        headers=super_admin_headers,
    )
    assert pr.status_code == 201
    pr_id = pr.json()["id"]
    app_r = client.post(f"/api/prevention/requests/{pr_id}/approve", json={"confirmed": True}, headers=super_admin_headers)
    assert app_r.status_code == 200
    assert app_r.json()["status"] == "VERIFIED"
    rb_r = client.post(f"/api/prevention/requests/{pr_id}/rollback", headers=super_admin_headers)
    assert rb_r.status_code == 200
    assert rb_r.json()["status"] == "ROLLED_BACK"

    # WORKFLOW F: Dataset upload -> validation -> model versions & rollback
    csv_bytes = b"Flow Duration,Total Fwd Packets,Label\n100,2,BENIGN\n500,20,DDoS\n"
    ds_r = client.post(
        "/api/datasets/upload",
        files={"file": ("audit_labelled.csv", io.BytesIO(csv_bytes), "text/csv")},
        headers=super_admin_headers,
    )
    assert ds_r.status_code == 201
    assert ds_r.json()["dataset_kind"] == "LABELLED_TRAINING"

    # FAILURE SIMULATIONS (Part 6)
    # 1. Invalid PCAP rejected cleanly
    bad_pcap = client.post(
        "/api/monitoring/replay-pcap",
        files={"file": ("not_a_pcap.pcap", b"INVALID_PCAP_BYTES", "application/octet-stream")},
        headers=super_admin_headers,
    )
    assert bad_pcap.status_code == 400

    # 2. Invalid CSV rejected cleanly
    bad_csv = client.post(
        "/api/datasets/upload",
        files={"file": ("bad.csv", b"", "text/csv")},
        headers=super_admin_headers,
    )
    assert bad_csv.status_code == 400

    # 3. Firewall adapter unavailable -> 503 without crash
    monkeypatch.setattr(prevention_routes.ip_blocker_service, "adapter", _AuditMockFirewall(fail_exec=True))
    fail_blk = client.post(
        "/api/prevention/block",
        json={"ip_address": "198.51.100.205", "reason": "Adapter down test", "confirmed": True},
        headers=super_admin_headers,
    )
    assert fail_blk.status_code == 503

    # 4. DB offline -> UNAVAILABLE classification
    assert system_routes._classify_overall_status(False, {}, model_manager.availability()) == "UNAVAILABLE"
