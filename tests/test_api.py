"""Integration tests for FastAPI endpoints, reports, threat intel, alerts, and WebSockets."""

from __future__ import annotations


def _register_admin(client):
    res = client.post(
        "/api/auth/register",
        json={
            "username": "apiadmin",
            "email": "apiadmin@example.com",
            "full_name": "API Admin",
            "password": "AdminPassword123",
        },
    )
    assert res.status_code == 201
    return {"Authorization": f"Bearer {res.json()['access_token']}"}


def test_health_dashboard_reports_and_threat_intel(client):
    health = client.get("/api/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"

    headers = _register_admin(client)

    # Empty DB dashboard must report exact 0 counts (no fake traffic data)
    ov = client.get("/api/dashboard/overview", headers=headers)
    assert ov.status_code == 200
    ov_data = ov.json()
    assert ov_data["total_network_flows"] == 0
    assert ov_data["detected_intrusions"] == 0

    # Threat intel refuses to send private IP externally
    ti_priv = client.post(
        "/api/analytics/threat-intel/lookup",
        json={"ip_address": "192.168.1.50"},
        headers=headers,
    )
    assert ti_priv.status_code == 200
    assert ti_priv.json()["external_lookup_skipped"] is True

    # Public IP without API keys reports unconfigured honestly
    ti_pub = client.post(
        "/api/analytics/threat-intel/lookup",
        json={"ip_address": "8.8.8.8"},
        headers=headers,
    )
    assert ti_pub.status_code == 200
    assert ti_pub.json()["configured"] is False

    # Generate PDF and CSV reports
    pdf_res = client.post(
        "/api/reports/generate",
        json={"report_type": "executive_summary", "format": "pdf", "days": 7},
        headers=headers,
    )
    assert pdf_res.status_code == 200
    pdf_name = pdf_res.json()["filename"]
    assert pdf_name.endswith(".pdf")

    dl_pdf = client.get(f"/api/reports/download/{pdf_name}", headers=headers)
    assert dl_pdf.status_code == 200
    assert dl_pdf.content.startswith(b"%PDF")

    csv_res = client.post(
        "/api/reports/generate",
        json={"report_type": "intrusion_csv", "format": "csv", "days": 7},
        headers=headers,
    )
    assert csv_res.status_code == 200
    assert csv_res.json()["filename"].endswith(".csv")

    # Path traversal rejected
    traversal = client.get("/api/reports/download/..%2F..%2F.env", headers=headers)
    assert traversal.status_code in {400, 404}


def test_websocket_channels_connect(client):
    with client.websocket_connect("/ws/monitoring") as ws:
        msg = ws.receive_json()
        assert msg["channel"] == "monitoring"
        assert msg["event"] == "connected"
        ws.send_text("ping")
        pong = ws.receive_json()
        assert pong["event"] == "pong"

    with client.websocket_connect("/ws/alerts") as ws:
        msg = ws.receive_json()
        assert msg["channel"] == "alerts"
        assert msg["event"] == "connected"
