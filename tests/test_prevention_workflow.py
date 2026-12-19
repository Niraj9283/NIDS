"""Comprehensive tests for prevention modes, approval workflow, safeguards, and mocked firewall adapters."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Dict, List, Tuple

import pytest

from backend.app.database import connection, models
from backend.app.routes import prevention as prevention_routes
from prevention.firewall_manager import AbstractFirewallAdapter, validate_blockable_ip
from prevention.ip_blocker import DuplicateBlockError, IPBlockerService, IPSMode


class MockFirewallAdapter(AbstractFirewallAdapter):
    adapter_name = "mock_firewall"

    def __init__(self, available: bool = True, deny_permission: bool = False) -> None:
        self.available = available
        self.deny_permission = deny_permission
        self.rules: Dict[str, str] = {}

    def is_available(self) -> Tuple[bool, str]:
        if not self.available:
            return False, "Mock firewall service stopped"
        return True, "Mock firewall ready"

    def block_ip(self, ip: str, reason: str = "") -> Dict[str, object]:
        if self.deny_permission:
            raise PermissionError("Mock firewall: administrator privilege required")
        self.rules[ip] = reason
        return {"applied": True, "adapter": self.adapter_name, "ip": ip, "simulated": False}

    def unblock_ip(self, ip: str) -> Dict[str, object]:
        if self.deny_permission:
            raise PermissionError("Mock firewall: administrator privilege required")
        existed = ip in self.rules
        self.rules.pop(ip, None)
        return {"removed": existed, "adapter": self.adapter_name, "ip": ip, "simulated": False}

    def list_rules(self) -> List[str]:
        return list(self.rules.keys())


def _register_and_login_viewer(client) -> dict:
    client.post(
        "/api/auth/register",
        json={
            "username": "prev_viewer",
            "email": "prev_viewer@example.com",
            "full_name": "Viewer",
            "password": "ViewerPassword123!",
        },
    )
    login = client.post(
        "/api/auth/login",
        json={"email": "prev_viewer@example.com", "password": "ViewerPassword123!"},
    )
    assert login.status_code == 200
    return {"Authorization": f"Bearer {login.json()['access_token']}"}


def test_ip_blocker_unit_safeguards_with_mocked_adapter():
    mock = MockFirewallAdapter()
    blocker = IPBlockerService(
        adapter=mock,
        mode=IPSMode.APPROVAL_REQUIRED,
        protected_ips={"127.0.0.1", "::1", "203.0.113.1"},
        max_concurrent_blocks=2,
    )

    # Invalid IP rejected
    with pytest.raises(ValueError):
        validate_blockable_ip("999.999.999.999")

    # Allowlisted management IP rejected
    with pytest.raises(PermissionError):
        blocker.block_ip("203.0.113.1", reason="Mgmt", confirmed=True)

    # RFC1918 private network protection
    with pytest.raises(PermissionError):
        blocker.block_ip("192.168.1.50", reason="Internal host", confirmed=True)

    # Duplicate block prevented
    res = blocker.block_ip("203.0.113.77", reason="C2", confirmed=True)
    assert res["verified"] is True
    with pytest.raises(DuplicateBlockError):
        blocker.block_ip("203.0.113.77", reason="C2", confirmed=True, active_ips={"203.0.113.77"})

    # Max concurrent blocks enforced
    with pytest.raises(RuntimeError):
        blocker.block_ip(
            "203.0.113.88",
            reason="Scan",
            confirmed=True,
            active_ips={"203.0.113.77", "203.0.113.78"},
        )

    # Adapter unavailable handled safely
    blocker.adapter = MockFirewallAdapter(available=False)
    with pytest.raises(RuntimeError):
        blocker.block_ip("203.0.113.99", reason="BruteForce", confirmed=True)

    # Permission denied from firewall adapter
    blocker.adapter = MockFirewallAdapter(available=True, deny_permission=True)
    with pytest.raises(PermissionError):
        blocker.block_ip("203.0.113.99", reason="BruteForce", confirmed=True)

    # Emergency disable halts all blocking
    blocker.adapter = mock
    blocker.set_emergency_disabled(True, reason="Maintenance")
    with pytest.raises(PermissionError):
        blocker.block_ip("203.0.113.99", reason="BruteForce", confirmed=True)


def test_prevention_approval_rejection_expiration_rollback_and_kill_switch(client, super_admin_headers, monkeypatch):
    mock_adapter = MockFirewallAdapter()
    monkeypatch.setattr(prevention_routes.ip_blocker_service, "adapter", mock_adapter)
    monkeypatch.setattr(prevention_routes.ip_blocker_service, "mode", IPSMode.DETECTION_ONLY)
    monkeypatch.setattr(prevention_routes.ip_blocker_service, "emergency_disabled", False)

    viewer_headers = _register_and_login_viewer(client)

    # Non-admin cannot switch mode, approve, or block
    assert (
        client.post("/api/prevention/mode", json={"ips_mode": "APPROVAL_REQUIRED"}, headers=viewer_headers).status_code
        == 403
    )

    # Create recommendation
    req1 = client.post(
        "/api/prevention/requests",
        json={
            "target_ip": "198.51.100.77",
            "threat_severity": "CRITICAL",
            "model_confidence": 0.96,
            "reason": "DDoS SYN flood",
            "duration_minutes": 30,
        },
        headers=super_admin_headers,
    )
    assert req1.status_code == 201
    req1_id = req1.json()["id"]

    # In DETECTION_ONLY mode, approval execution is blocked (403)
    deny_exec = client.post(
        f"/api/prevention/requests/{req1_id}/approve",
        json={"confirmed": True},
        headers=super_admin_headers,
    )
    assert deny_exec.status_code == 403

    # Re-create request and switch to APPROVAL_REQUIRED
    assert (
        client.post("/api/prevention/mode", json={"ips_mode": "APPROVAL_REQUIRED"}, headers=super_admin_headers).status_code
        == 200
    )
    req2 = client.post(
        "/api/prevention/requests",
        json={
            "target_ip": "198.51.100.77",
            "threat_severity": "CRITICAL",
            "model_confidence": 0.96,
            "reason": "DDoS SYN flood",
            "duration_minutes": 30,
        },
        headers=super_admin_headers,
    )
    assert req2.status_code == 201
    req2_id = req2.json()["id"]

    # Approve -> executes on mocked adapter + verifies
    app_res = client.post(
        f"/api/prevention/requests/{req2_id}/approve",
        json={"confirmed": True},
        headers=super_admin_headers,
    )
    assert app_res.status_code == 200
    assert app_res.json()["status"] == "VERIFIED"
    assert app_res.json()["verified"] is True
    assert "198.51.100.77" in mock_adapter.list_rules()

    # Duplicate block is rejected (409)
    dup = client.post(
        "/api/prevention/block",
        json={"ip_address": "198.51.100.77", "reason": "Dup", "confirmed": True},
        headers=super_admin_headers,
    )
    assert dup.status_code == 409

    # Rollback removes block and marks ROLLED_BACK
    rb = client.post(f"/api/prevention/requests/{req2_id}/rollback", headers=super_admin_headers)
    assert rb.status_code == 200
    assert rb.json()["status"] == "ROLLED_BACK"
    assert "198.51.100.77" not in mock_adapter.list_rules()

    # Rejection workflow
    req3 = client.post(
        "/api/prevention/requests",
        json={
            "target_ip": "198.51.100.88",
            "threat_severity": "MEDIUM",
            "model_confidence": 0.72,
            "reason": "Suspected scanner",
            "duration_minutes": 15,
        },
        headers=super_admin_headers,
    )
    assert req3.status_code == 201
    rej = client.post(
        f"/api/prevention/requests/{req3.json()['id']}/reject",
        json={"reason": "Confirmed authorized vulnerability scanner"},
        headers=super_admin_headers,
    )
    assert rej.status_code == 200
    assert rej.json()["status"] == "REJECTED"

    # Expiration & automatic unblocking
    blk_exp = client.post(
        "/api/prevention/block",
        json={"ip_address": "198.51.100.99", "reason": "Short block", "confirmed": True, "duration_minutes": 10},
        headers=super_admin_headers,
    )
    assert blk_exp.status_code == 200
    assert "198.51.100.99" in mock_adapter.list_rules()

    db = next(client.app.dependency_overrides[connection.get_db]())
    try:
        row = db.query(models.BlockedIP).filter(models.BlockedIP.ip_address == "198.51.100.99").first()
        assert row is not None
        row.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
        db.commit()
    finally:
        db.close()

    exp_res = client.post("/api/prevention/expire", headers=super_admin_headers)
    assert exp_res.status_code == 200
    assert exp_res.json()["expired_count"] == 1
    assert "198.51.100.99" not in mock_adapter.list_rules()

    # Emergency kill switch blocks new actions and rolls back active blocks
    blk_em = client.post(
        "/api/prevention/block",
        json={"ip_address": "198.51.100.120", "reason": "Active threat", "confirmed": True, "duration_minutes": 60},
        headers=super_admin_headers,
    )
    assert blk_em.status_code == 200
    em = client.post(
        "/api/prevention/emergency-disable",
        json={"disabled": True, "reason": "Incident response freeze", "rollback_active_blocks": True},
        headers=super_admin_headers,
    )
    assert em.status_code == 200
    assert em.json()["emergency_disabled"] is True
    assert em.json()["rolled_back_blocks"] == 1
    assert "198.51.100.120" not in mock_adapter.list_rules()

    # Attempting to block while emergency kill switch is active returns 403
    halted = client.post(
        "/api/prevention/block",
        json={"ip_address": "198.51.100.121", "reason": "Should halt", "confirmed": True},
        headers=super_admin_headers,
    )
    assert halted.status_code == 403
