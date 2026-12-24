"""Comprehensive authentication lifecycle, session management, lockout, and 4-tier RBAC tests."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import jwt


def test_registration_verification_login_and_incorrect_password(client):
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

    # Self-registration always assigns VIEWER (never auto-admin)
    reg = client.post(
        "/api/auth/register",
        json={
            "username": "viewer1",
            "email": "viewer1@example.com",
            "full_name": "Viewer One",
            "password": "ViewerPassword123",
        },
    )
    assert reg.status_code == 201
    data = reg.json()
    assert data["user"]["role"] == "VIEWER"
    assert data["user"]["is_verified"] is False
    verify_token = reg.headers.get("X-Verification-Token")
    assert verify_token

    # Email verification works
    ver = client.post("/api/auth/verify-email", json={"token": verify_token})
    assert ver.status_code == 200
    assert ver.json()["is_verified"] is True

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

    # Incorrect password returns 401
    bad_login = client.post(
        "/api/auth/login",
        json={"email": "viewer1@example.com", "password": "WrongPassword99"},
    )
    assert bad_login.status_code == 401

    # Valid login succeeds (case-insensitive email)
    good_login = client.post(
        "/api/auth/login",
        json={"email": "Viewer1@Example.com", "password": "ViewerPassword123"},
    )
    assert good_login.status_code == 200
    assert good_login.json()["user"]["is_verified"] is True


def test_unauthorized_access_never_creates_default_admin(client, monkeypatch):
    # When AUTH_REQUIRED=true, unauthenticated requests must return 401
    monkeypatch.setenv("AUTH_REQUIRED", "true")
    from backend.app.config import get_settings

    get_settings.cache_clear()
    for path in (
        "/api/auth/me",
        "/api/dashboard/overview",
        "/api/settings",
        "/api/system/logs",
        "/api/auth/users",
    ):
        assert client.get(path).status_code == 401
    assert client.post("/api/monitoring/start", json={"use_sample_mode": True}).status_code == 401
    assert (
        client.post(
            "/api/prevention/block",
            json={"ip_address": "198.51.100.1", "reason": "Test", "confirmed": True},
        ).status_code
        == 401
    )

    # When AUTH_REQUIRED=false (direct-admin mode), app opens directly as SUPER_ADMIN
    monkeypatch.setenv("AUTH_REQUIRED", "false")
    get_settings.cache_clear()
    me = client.get("/api/auth/me")
    assert me.status_code == 200
    assert me.json()["role"] == "SUPER_ADMIN"


def test_expired_token_and_refresh_rotation_and_revocation_and_logout(client):
    reg = client.post(
        "/api/auth/register",
        json={
            "username": "rotuser",
            "email": "rot@example.com",
            "full_name": "Rotation User",
            "password": "RotPassword123",
        },
    )
    assert reg.status_code == 201
    access1 = reg.json()["access_token"]
    refresh1 = reg.json()["refresh_token"]

    # Expired access token is rejected with 401
    from backend.app.config import get_settings

    cfg = get_settings()
    expired_payload = {
        "sub": str(reg.json()["user"]["id"]),
        "role": "VIEWER",
        "type": "access",
        "iss": cfg.JWT_ISSUER,
        "aud": cfg.JWT_AUDIENCE,
        "sid": reg.json()["session_id"],
        "iat": int((datetime.now(timezone.utc) - timedelta(hours=2)).timestamp()),
        "exp": int((datetime.now(timezone.utc) - timedelta(hours=1)).timestamp()),
    }
    expired_tok = jwt.encode(expired_payload, cfg.SECRET_KEY, algorithm=cfg.JWT_ALGORITHM)
    assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {expired_tok}"}).status_code == 401

    # Refresh token rotation issues new tokens and revokes old refresh token
    ref_res = client.post("/api/auth/refresh", json={"refresh_token": refresh1})
    assert ref_res.status_code == 200
    access2 = ref_res.json()["access_token"]
    refresh2 = ref_res.json()["refresh_token"]
    assert refresh2 != refresh1

    # Reusing revoked refresh1 fails with 401 AND revokes the session for safety
    reuse_res = client.post("/api/auth/refresh", json={"refresh_token": refresh1})
    assert reuse_res.status_code == 401
    assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {access2}"}).status_code == 401

    # Fresh login -> logout invalidates session and refresh token
    login_res = client.post(
        "/api/auth/login",
        json={"username": "rotuser", "password": "RotPassword123"},
    )
    assert login_res.status_code == 200
    access3 = login_res.json()["access_token"]
    refresh3 = login_res.json()["refresh_token"]

    out_res = client.post("/api/auth/logout", headers={"Authorization": f"Bearer {access3}"})
    assert out_res.status_code == 200
    assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {access3}"}).status_code == 401
    assert client.post("/api/auth/refresh", json={"refresh_token": refresh3}).status_code == 401


def test_account_lockout_and_password_reset_and_change(client):
    reg = client.post(
        "/api/auth/register",
        json={
            "username": "lockuser",
            "email": "lock@example.com",
            "full_name": "Lock User",
            "password": "LockPassword123",
        },
    )
    assert reg.status_code == 201
    old_access = reg.json()["access_token"]

    # Trigger 5 failed logins -> account locked (423)
    for _ in range(5):
        r = client.post("/api/auth/login", json={"email": "lock@example.com", "password": "BadPassword1"})
        assert r.status_code == 401
    locked_res = client.post("/api/auth/login", json={"email": "lock@example.com", "password": "LockPassword123"})
    assert locked_res.status_code == 423

    # Password reset flow unlocks account, invalidates old sessions, and sets new password
    forgot_res = client.post("/api/auth/forgot-password", json={"email": "lock@example.com"})
    assert forgot_res.status_code == 200
    reset_token = forgot_res.headers.get("X-Reset-Token")
    assert reset_token

    reset_res = client.post(
        "/api/auth/reset-password",
        json={"token": reset_token, "new_password": "NewLockPassword456"},
    )
    assert reset_res.status_code == 200

    # Old access token was invalidated by password reset
    assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {old_access}"}).status_code == 401

    # Login with new password works
    new_login = client.post(
        "/api/auth/login",
        json={"email": "lock@example.com", "password": "NewLockPassword456"},
    )
    assert new_login.status_code == 200
    tok = new_login.json()["access_token"]

    # Password change works
    chg = client.post(
        "/api/auth/change-password",
        json={"current_password": "NewLockPassword456", "new_password": "ChangedPass789"},
        headers={"Authorization": f"Bearer {tok}"},
    )
    assert chg.status_code == 200


def test_session_expiration_and_revocation(client):
    reg = client.post(
        "/api/auth/register",
        json={
            "username": "sessuser",
            "email": "sess@example.com",
            "full_name": "Session User",
            "password": "SessPassword123",
        },
    )
    tok1 = reg.json()["access_token"]
    sid1 = reg.json()["session_id"]

    login2 = client.post(
        "/api/auth/login",
        json={"username": "sessuser", "password": "SessPassword123"},
    )
    tok2 = login2.json()["access_token"]

    # List sessions and revoke session 1 from session 2
    sess_list = client.get("/api/auth/sessions", headers={"Authorization": f"Bearer {tok2}"})
    assert sess_list.status_code == 200
    assert len(sess_list.json()["items"]) == 2

    rev = client.delete(f"/api/auth/sessions/{sid1}", headers={"Authorization": f"Bearer {tok2}"})
    assert rev.status_code == 200
    assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {tok1}"}).status_code == 401

    # Simulate session expiration in DB for session 2 -> 401
    from backend.app.database import connection, models

    db = connection.SessionLocal()
    try:
        s2 = db.query(models.UserSession).filter(models.UserSession.session_id == login2.json()["session_id"]).first()
        s2.expires_at = datetime.now(timezone.utc) - timedelta(minutes=5)
        db.commit()
    finally:
        db.close()

    assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {tok2}"}).status_code == 401


def test_four_tier_rbac_enforcement(client, super_admin_headers):
    # Register 3 users (all start as VIEWER)
    users = {}
    for uname in ("secadmin", "analyst", "viewer"):
        r = client.post(
            "/api/auth/register",
            json={
                "username": uname,
                "email": f"{uname}@example.com",
                "full_name": uname.title(),
                "password": "RolePassword123",
            },
        )
        assert r.status_code == 201
        users[uname] = {
            "id": r.json()["user"]["id"],
            "headers": {"Authorization": f"Bearer {r.json()['access_token']}"},
        }

    # SUPER_ADMIN promotes secadmin -> SECURITY_ADMIN and analyst -> SECURITY_ANALYST
    assert (
        client.patch(
            f"/api/auth/users/{users['secadmin']['id']}",
            json={"role": "SECURITY_ADMIN"},
            headers=super_admin_headers,
        ).status_code
        == 200
    )
    assert (
        client.patch(
            f"/api/auth/users/{users['analyst']['id']}",
            json={"role": "SECURITY_ANALYST"},
            headers=super_admin_headers,
        ).status_code
        == 200
    )

    # VIEWER: read-only dashboard, reports, system health allowed; admin/analyst actions forbidden (403)
    vh = users["viewer"]["headers"]
    assert client.get("/api/dashboard/overview", headers=vh).status_code == 200
    assert client.get("/api/reports", headers=vh).status_code == 200
    assert client.get("/api/system/health", headers=vh).status_code == 200
    assert client.get("/api/auth/users", headers=vh).status_code == 403
    assert client.get("/api/settings", headers=vh).status_code == 403
    assert client.get("/api/system/logs", headers=vh).status_code == 403
    assert client.post("/api/reports/generate", json={"report_type": "executive_summary", "format": "pdf"}, headers=vh).status_code == 403

    # SECURITY_ANALYST: can investigate incidents & generate reports, but CANNOT change security config, models, or monitoring
    ah = users["analyst"]["headers"]
    assert client.get("/api/alerts", headers=ah).status_code == 200
    assert (
        client.post(
            "/api/incidents",
            json={"title": "Probe", "summary": "Test", "severity": "LOW", "primary_source_ip": "198.51.100.5"},
            headers=ah,
        ).status_code
        == 201
    )
    assert client.patch("/api/settings", json={"ips_mode": "ALERT_ONLY"}, headers=ah).status_code == 403
    assert client.post("/api/monitoring/start", json={"use_sample_mode": True}, headers=ah).status_code == 403
    assert client.get("/api/auth/users", headers=ah).status_code == 403

    # SECURITY_ADMIN: can manage monitoring, but CANNOT manage users or system settings
    sah = users["secadmin"]["headers"]
    st = client.post("/api/monitoring/start", json={"interface": "SAMPLE_DATASET_REPLAY", "use_sample_mode": True}, headers=sah)
    assert st.status_code == 200
    assert client.post("/api/monitoring/stop", headers=sah).status_code == 200
    assert client.get("/api/auth/users", headers=sah).status_code == 403
    assert client.patch("/api/settings", json={"ips_mode": "ALERT_ONLY"}, headers=sah).status_code == 403

    # SUPER_ADMIN: full access to users, settings, audit logs
    assert client.get("/api/auth/users", headers=super_admin_headers).status_code == 200
    assert client.get("/api/settings", headers=super_admin_headers).status_code == 200
    assert client.get("/api/system/logs", headers=super_admin_headers).status_code == 200
