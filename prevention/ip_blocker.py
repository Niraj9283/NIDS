"""Controlled IP blocker enforcing IPS modes, safeguards, confirmation, verification, and kill switch."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Dict, Optional, Set

from prevention.firewall_manager import (
    AbstractFirewallAdapter,
    SimulatedFirewallAdapter,
    validate_blockable_ip,
)


class DuplicateBlockError(ValueError):
    """Raised when attempting to block an IP that is already actively blocked."""


class IPSMode(str, Enum):
    DETECTION_ONLY = "DETECTION_ONLY"
    SIMULATION = "SIMULATION"
    APPROVAL_REQUIRED = "APPROVAL_REQUIRED"
    POLICY_CONTROLLED_AUTOMATION = "POLICY_CONTROLLED_AUTOMATION"
    # Legacy aliases preserved for backward compatibility
    ALERT_ONLY = "ALERT_ONLY"
    MANUAL_PREVENTION = "MANUAL_PREVENTION"
    CONTROLLED_AUTOMATIC_PREVENTION = "CONTROLLED_AUTOMATIC_PREVENTION"


class IPBlockerService:
    """Coordinates IP blocking safeguards, expiration, verification, kill switch, and adapter execution."""

    def __init__(
        self,
        adapter: Optional[AbstractFirewallAdapter] = None,
        mode: IPSMode = IPSMode.DETECTION_ONLY,
        protected_ips: Optional[Set[str]] = None,
        critical_ips: Optional[Set[str]] = None,
        max_concurrent_blocks: int = 100,
        allow_private_blocks: bool = False,
    ) -> None:
        self.adapter = adapter or SimulatedFirewallAdapter()
        self.simulation_adapter = SimulatedFirewallAdapter()
        self.mode = mode
        self.protected_ips: Set[str] = set(protected_ips or {"127.0.0.1", "::1"})
        self.critical_ips: Set[str] = set(critical_ips or set())
        self.max_concurrent_blocks = max_concurrent_blocks
        self.allow_private_blocks = allow_private_blocks
        self.emergency_disabled: bool = False
        self.emergency_reason: Optional[str] = None

    def set_emergency_disabled(self, disabled: bool, reason: str = "Emergency kill switch toggled") -> None:
        self.emergency_disabled = disabled
        self.emergency_reason = reason if disabled else None

    def block_ip(
        self,
        ip: str,
        reason: str,
        confirmed: bool = False,
        duration_minutes: Optional[int] = 60,
        is_automatic: bool = False,
        policy_approved: bool = False,
        override_private: bool = False,
        active_ips: Optional[Set[str]] = None,
    ) -> Dict[str, object]:
        if self.emergency_disabled:
            raise PermissionError(
                f"Emergency kill switch is active ({self.emergency_reason or 'disabled'}); all blocking is halted."
            )

        ip_obj = validate_blockable_ip(
            ip,
            protected_ips=self.protected_ips,
            allow_private=self.allow_private_blocks or override_private,
            critical_ips=self.critical_ips,
        )
        ip_str = str(ip_obj)

        if active_ips is not None:
            if ip_str in active_ips:
                raise DuplicateBlockError(f"IP {ip_str} is already actively blocked (duplicate block prevented).")
            if len(active_ips) >= self.max_concurrent_blocks:
                raise RuntimeError(
                    f"Maximum concurrent block limit ({self.max_concurrent_blocks}) reached; cannot block {ip_str}."
                )

        if self.mode in {IPSMode.DETECTION_ONLY, IPSMode.ALERT_ONLY}:
            raise PermissionError(
                f"IPS mode is {self.mode.value}; active IP blocking is disabled. Switch to SIMULATION, APPROVAL_REQUIRED, or POLICY_CONTROLLED_AUTOMATION."
            )

        if self.mode == IPSMode.SIMULATION:
            result = self.simulation_adapter.block_ip(ip_str, reason=reason)
            verified = self.simulation_adapter.verify_block(ip_str)
            expires_at = (
                datetime.now(timezone.utc) + timedelta(minutes=duration_minutes)
                if duration_minutes and duration_minutes > 0
                else None
            )
            return {
                **result,
                "verified": verified,
                "reason": reason,
                "expires_at": expires_at.isoformat() if expires_at else None,
                "mode": self.mode.value,
            }

        if is_automatic:
            if self.mode not in {IPSMode.POLICY_CONTROLLED_AUTOMATION, IPSMode.CONTROLLED_AUTOMATIC_PREVENTION}:
                raise PermissionError(
                    f"Automatic blocking is prohibited in IPS mode {self.mode.value}."
                )
            if not policy_approved:
                raise PermissionError("Automatic block requires an explicit matching policy approval.")
        else:
            if not confirmed:
                raise ValueError("Manual/approved IP block requires explicit confirmation (confirmed=True).")

        avail, msg = self.adapter.is_available()
        if not avail:
            raise RuntimeError(f"Firewall adapter '{self.adapter.adapter_name}' is unavailable: {msg}")

        result = self.adapter.block_ip(ip_str, reason=reason)
        verified = self.adapter.verify_block(ip_str)
        expires_at = (
            datetime.now(timezone.utc) + timedelta(minutes=duration_minutes)
            if duration_minutes and duration_minutes > 0
            else None
        )
        return {
            **result,
            "verified": verified,
            "reason": reason,
            "expires_at": expires_at.isoformat() if expires_at else None,
            "mode": self.mode.value,
        }

    def unblock_ip(self, ip: str, confirmed: bool = True) -> Dict[str, object]:
        if not confirmed:
            raise ValueError("Unblock requires confirmation.")
        target_adapter = (
            self.simulation_adapter
            if self.mode == IPSMode.SIMULATION
            else self.adapter
        )
        res = target_adapter.unblock_ip(ip)
        verified_removed = target_adapter.verify_unblock(ip)
        return {**res, "verified_removed": verified_removed}
