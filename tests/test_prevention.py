"""Tests for IPS safeguards, loopback protection, confirmation checks, and SQL injection resistance."""

from __future__ import annotations

import pytest

from prevention.firewall_manager import SimulatedFirewallAdapter, validate_blockable_ip
from prevention.ip_blocker import IPBlockerService, IPSMode


def test_ip_blocker_safeguards_and_modes():
    adapter = SimulatedFirewallAdapter()
    blocker = IPBlockerService(adapter=adapter, mode=IPSMode.DETECTION_ONLY, protected_ips={"127.0.0.1", "10.0.0.1"})

    # Loopback always rejected
    with pytest.raises(PermissionError):
        validate_blockable_ip("127.0.0.1")
    with pytest.raises(PermissionError):
        validate_blockable_ip("::1")

    # Invalid IP rejected
    with pytest.raises(ValueError):
        validate_blockable_ip("not-an-ip'; DROP TABLE users;--")

    # Protected management IP rejected
    with pytest.raises(PermissionError):
        blocker.block_ip("10.0.0.1", reason="test", confirmed=True)

    # DETECTION_ONLY prohibits blocking
    with pytest.raises(PermissionError):
        blocker.block_ip("203.0.113.45", reason="PortScan", confirmed=True)

    # MANUAL_PREVENTION requires explicit confirmation
    blocker.mode = IPSMode.MANUAL_PREVENTION
    with pytest.raises(ValueError):
        blocker.block_ip("203.0.113.45", reason="PortScan", confirmed=False)

    # Valid confirmed manual block succeeds
    res = blocker.block_ip("203.0.113.45", reason="Verified PortScan", confirmed=True, duration_minutes=30)
    assert res["applied"] is True
    assert "203.0.113.45" in adapter.list_rules()

    # Unblock succeeds
    unb = blocker.unblock_ip("203.0.113.45", confirmed=True)
    assert unb["removed"] is True
    assert "203.0.113.45" not in adapter.list_rules()


def test_prevention_api_and_sql_injection_resistance(client):
    reg = client.post(
        "/api/auth/register",
        json={
            "username": "ipsadmin",
            "email": "ips@example.com",
            "full_name": "IPS Admin",
            "password": "AdminPassword123",
        },
    )
    token = reg.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    # Default mode is DETECTION_ONLY -> block rejected with 403
    blocked_default = client.post(
        "/api/prevention/block",
        json={"ip_address": "198.51.100.9", "reason": "Test", "confirmed": True},
        headers=headers,
    )
    assert blocked_default.status_code == 403

    # Switch to MANUAL_PREVENTION via settings
    upd = client.patch("/api/settings", json={"ips_mode": "MANUAL_PREVENTION"}, headers=headers)
    assert upd.status_code == 200

    # SQL injection attempt in ip_address fails validation
    sqli = client.post(
        "/api/prevention/block",
        json={"ip_address": "1.2.3.4' OR 1=1;--", "reason": "SQLi", "confirmed": True},
        headers=headers,
    )
    assert sqli.status_code == 400

    # Valid block & unblock via API
    blk = client.post(
        "/api/prevention/block",
        json={"ip_address": "198.51.100.9", "reason": "Confirmed scan", "confirmed": True, "duration_minutes": 15},
        headers=headers,
    )
    assert blk.status_code == 200
    assert len(client.get("/api/prevention/blocklist", headers=headers).json()["items"]) == 1

    unb = client.post(
        "/api/prevention/unblock",
        json={"ip_address": "198.51.100.9", "confirmed": True},
        headers=headers,
    )
    assert unb.status_code == 200
    assert len(client.get("/api/prevention/blocklist", headers=headers).json()["items"]) == 0
