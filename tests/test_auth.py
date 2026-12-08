"""Authentication, JWT refresh, password validation, and RBAC enforcement tests."""

from __future__ import annotations


def test_register_login_refresh_and_rbac(client):
    # Weak password rejected
    bad_pw = client.post(
        "/api/auth/register",
        json={
            "username": "weakuser",
            "email": "weak@example.com",
            "full_name": "Weak User",
            "password": "lowercaseonly",
        },
    )
    assert bad_pw.status_code == 422

    # First registered user becomes ADMIN
    reg_admin = client.post(
        "/api/auth/register",
        json={
            "username": "socadmin",
            "email": "admin@example.com",
            "full_name": "SOC Admin",
            "password": "AdminPassword123",
        },
    )
    assert reg_admin.status_code == 201
    admin_data = reg_admin.json()
    assert admin_data["user"]["role"] == "ADMIN"
    admin_token = admin_data["access_token"]

    # Second registered user defaults to VIEWER
    reg_viewer = client.post(
        "/api/auth/register",
        json={
            "username": "viewer1",
            "email": "viewer@example.com",
            "full_name": "Viewer One",
            "password": "ViewerPassword123",
        },
    )
    assert reg_viewer.status_code == 201
    viewer_data = reg_viewer.json()
    assert viewer_data["user"]["role"] == "VIEWER"
    viewer_token = viewer_data["access_token"]

    # Duplicate username rejected
    dup = client.post(
        "/api/auth/register",
        json={
            "username": "viewer1",
            "email": "other@example.com",
            "full_name": "Dup",
            "password": "ViewerPassword123",
        },
    )
    assert dup.status_code == 409

    # Login succeeds with email (case-insensitive) and returns valid JWT
    login_res = client.post(
        "/api/auth/login",
        json={"email": "Admin@Example.com", "password": "AdminPassword123"},
    )
    assert login_res.status_code == 200
    assert "access_token" in login_res.json()

    # Legacy username login also works
    legacy_login_res = client.post(
        "/api/auth/login",
        json={"username": "socadmin", "password": "AdminPassword123"},
    )
    assert legacy_login_res.status_code == 200

    # /me requires auth
    assert client.get("/api/auth/me").status_code == 401
    me_res = client.get("/api/auth/me", headers={"Authorization": f"Bearer {admin_token}"})
    assert me_res.status_code == 200
    assert me_res.json()["username"] == "socadmin"

    # Refresh token flow works
    ref_res = client.post("/api/auth/refresh", json={"refresh_token": admin_data["refresh_token"]})
    assert ref_res.status_code == 200
    assert "access_token" in ref_res.json()

    # RBAC: VIEWER cannot list users or generate reports or block IPs
    assert (
        client.get("/api/auth/users", headers={"Authorization": f"Bearer {viewer_token}"}).status_code
        == 403
    )
    assert (
        client.post(
            "/api/reports/generate",
            json={"report_type": "executive_summary", "format": "pdf"},
            headers={"Authorization": f"Bearer {viewer_token}"},
        ).status_code
        == 403
    )

    # ADMIN can promote viewer1 -> SECURITY_ANALYST
    viewer_id = viewer_data["user"]["id"]
    promote = client.patch(
        f"/api/auth/users/{viewer_id}",
        json={"role": "SECURITY_ANALYST"},
        headers={"Authorization": f"Bearer {admin_token}"},
    )
    assert promote.status_code == 200
    assert promote.json()["role"] == "SECURITY_ANALYST"


def test_direct_operator_mode_without_login(client, monkeypatch):
    monkeypatch.setenv("AUTH_REQUIRED", "false")
    from backend.app.config import get_settings

    get_settings.cache_clear()
    me = client.get("/api/auth/me")
    assert me.status_code == 200
    assert me.json()["username"] == "operator"
    assert me.json()["role"] == "ADMIN"

    ov = client.get("/api/dashboard/overview")
    assert ov.status_code == 200
    assert "total_network_flows" in ov.json()
