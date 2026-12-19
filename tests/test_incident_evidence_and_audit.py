"""Tests for incident lifecycle transitions, concurrency, evidence vault, hash-chained audit logs, and PDF/JSON exports."""

from __future__ import annotations

from backend.app.database import connection, models


def _register_and_login_viewer(client) -> dict:
    reg = client.post(
        "/api/auth/register",
        json={
            "username": "viewer_user",
            "email": "viewer@example.com",
            "full_name": "Read Only Viewer",
            "password": "ViewerPassword123!",
        },
    )
    assert reg.status_code in (200, 201)
    login = client.post(
        "/api/auth/login",
        json={"email": "viewer@example.com", "password": "ViewerPassword123!"},
    )
    assert login.status_code == 200
    return {"Authorization": f"Bearer {login.json()['access_token']}"}


def test_incident_state_transitions_and_concurrency(client, super_admin_headers):
    cr = client.post(
        "/api/incidents",
        json={
            "title": "Lateral Movement Alert",
            "summary": "Repeated SMB authentication failures",
            "severity": "HIGH",
            "primary_source_ip": "198.51.100.44",
        },
        headers=super_admin_headers,
    )
    assert cr.status_code == 201
    inc = cr.json()
    inc_id = inc["id"]
    assert inc["version"] == 1

    # Valid transition OPEN -> TRIAGED -> INVESTIGATING -> CONTAINED
    for target_status, expected_ver in [("TRIAGED", 2), ("INVESTIGATING", 3), ("CONTAINED", 4)]:
        r = client.patch(
            f"/api/incidents/{inc_id}",
            json={"status": target_status, "version": expected_ver - 1},
            headers=super_admin_headers,
        )
        assert r.status_code == 200
        assert r.json()["status"] == target_status
        assert r.json()["version"] == expected_ver

    # Stale version triggers 409 Conflict
    stale = client.patch(
        f"/api/incidents/{inc_id}",
        json={"status": "RESOLVED", "version": 1},
        headers=super_admin_headers,
    )
    assert stale.status_code == 409

    # Close incident
    closed = client.post(
        f"/api/incidents/{inc_id}/close",
        json={"resolution_summary": "Host isolated and credentials rotated"},
        headers=super_admin_headers,
    )
    assert closed.status_code == 200
    assert closed.json()["status"] == "CLOSED"

    # Invalid transition from CLOSED -> TRIAGED returns 400
    invalid = client.patch(
        f"/api/incidents/{inc_id}",
        json={"status": "TRIAGED"},
        headers=super_admin_headers,
    )
    assert invalid.status_code == 400


def test_evidence_vault_tamper_detection_and_rbac(client, super_admin_headers):
    viewer_headers = _register_and_login_viewer(client)

    cr = client.post(
        "/api/incidents",
        json={
            "title": "Exfiltration Suspect",
            "summary": "Large outbound spike detected",
            "severity": "CRITICAL",
            "primary_source_ip": "203.0.113.10",
        },
        headers=super_admin_headers,
    )
    assert cr.status_code == 201
    inc_id = cr.json()["id"]

    # Viewer cannot collect, access, or export evidence
    assert client.post(f"/api/incidents/{inc_id}/evidence/collect", headers=viewer_headers).status_code == 403
    assert client.get(f"/api/incidents/{inc_id}/evidence", headers=viewer_headers).status_code == 403
    assert client.get(f"/api/incidents/{inc_id}/export?format=json", headers=viewer_headers).status_code == 403

    # Admin collects evidence
    col = client.post(f"/api/incidents/{inc_id}/evidence/collect", headers=super_admin_headers)
    assert col.status_code == 201
    assert col.json()["collected_count"] >= 1
    ev_id = col.json()["items"][0]["id"]

    # Verify evidence integrity passes
    ver = client.get(f"/api/incidents/{inc_id}/evidence/{ev_id}/verify", headers=super_admin_headers)
    assert ver.status_code == 200
    assert ver.json()["valid"] is True

    # Deletion is strictly forbidden (403)
    dele = client.delete(f"/api/incidents/{inc_id}/evidence/{ev_id}", headers=super_admin_headers)
    assert dele.status_code == 403

    # Simulate database tampering of evidence content
    db = next(client.app.dependency_overrides[connection.get_db]())
    try:
        ev_row = db.query(models.DigitalEvidence).filter(models.DigitalEvidence.id == ev_id).first()
        assert ev_row is not None
        ev_row.content_json = {"tampered": True}
        db.commit()
    finally:
        db.close()

    ver_after = client.get(f"/api/incidents/{inc_id}/evidence/{ev_id}/verify", headers=super_admin_headers)
    assert ver_after.status_code == 200
    assert ver_after.json()["valid"] is False

    # JSON and PDF report exports
    json_res = client.get(f"/api/incidents/{inc_id}/export?format=json", headers=super_admin_headers)
    assert json_res.status_code == 200
    report_json = json_res.json()
    assert report_json["incident_overview"]["id"] == inc_id
    assert "evidence" in report_json
    assert "timeline" in report_json
    assert "mitre_mapping" in report_json
    assert "resolution" in report_json

    pdf_res = client.get(f"/api/incidents/{inc_id}/export?format=pdf", headers=super_admin_headers)
    assert pdf_res.status_code == 200
    assert pdf_res.content.startswith(b"%PDF")


def test_hash_chained_audit_log_and_tamper_detection(client, super_admin_headers):
    # Create checkpoint
    cp = client.post("/api/incidents/audit/checkpoint", headers=super_admin_headers)
    assert cp.status_code == 201
    assert cp.json()["last_event_hash"]

    # Verify audit chain is valid
    chk = client.get("/api/incidents/audit/verify", headers=super_admin_headers)
    assert chk.status_code == 200
    assert chk.json()["valid"] is True
    assert chk.json()["entries_checked"] >= 1

    # Tamper with an audit log entry in the database
    db = next(client.app.dependency_overrides[connection.get_db]())
    try:
        row = db.query(models.AuditLog).order_by(models.AuditLog.id.asc()).first()
        assert row is not None
        row.action = "TAMPERED_ACTION"
        db.commit()
    finally:
        db.close()

    chk_tampered = client.get("/api/incidents/audit/verify", headers=super_admin_headers)
    assert chk_tampered.status_code == 200
    assert chk_tampered.json()["valid"] is False
