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


def test_health_dashboard_reports_and_threat_intel(client, super_admin_headers):
    health = client.get("/api/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"

    headers = super_admin_headers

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
    reg = client.post(
        "/api/auth/register",
        json={
            "username": "wsviewer",
            "email": "wsviewer@example.com",
            "full_name": "WS Viewer",
            "password": "ViewerPassword123",
        },
    )
    token = reg.json()["access_token"]

    with client.websocket_connect(f"/ws/monitoring?token={token}") as ws:
        msg = ws.receive_json()
        assert msg["channel"] == "monitoring"
        assert msg["event"] == "connected"
        ws.send_text("ping")
        pong = ws.receive_json()
        assert pong["event"] == "pong"

    with client.websocket_connect(f"/ws/alerts?token={token}") as ws:
        msg = ws.receive_json()
        assert msg["channel"] == "alerts"
        assert msg["event"] == "connected"

    # Dashboard minute-level traffic filter & audit logs
    headers = {"Authorization": f"Bearer {token}"}
    traffic_15m = client.get("/api/dashboard/traffic?minutes=15", headers=headers)
    assert traffic_15m.status_code == 200
    assert traffic_15m.json()["minutes"] == 15

    # VIEWER cannot access SUPER_ADMIN audit logs (403)
    sys_logs = client.get("/api/system/logs", headers=headers)
    assert sys_logs.status_code == 403
