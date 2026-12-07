"""Controlled IP blocker enforcing IPS modes, safeguards, confirmation, and audit logging."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Dict, Optional, Set

from prevention.firewall_manager import (
    AbstractFirewallAdapter,
    SimulatedFirewallAdapter,
    validate_blockable_ip,
)


class IPSMode(str, Enum):
    DETECTION_ONLY = "DETECTION_ONLY"
    ALERT_ONLY = "ALERT_ONLY"
    MANUAL_PREVENTION = "MANUAL_PREVENTION"
    CONTROLLED_AUTOMATIC_PREVENTION = "CONTROLLED_AUTOMATIC_PREVENTION"


class IPBlockerService:
    """Coordinates IP blocking safeguards, expiration, and adapter execution."""

    def __init__(
        self,
        adapter: Optional[AbstractFirewallAdapter] = None,
        mode: IPSMode = IPSMode.DETECTION_ONLY,
        protected_ips: Optional[Set[str]] = None,
    ) -> None:
        self.adapter = adapter or SimulatedFirewallAdapter()
        self.mode = mode
        self.protected_ips = protected_ips or {"127.0.0.1", "::1"}

    def block_ip(
        self,
        ip: str,
        reason: str,
        confirmed: bool = False,
        duration_minutes: Optional[int] = 60,
        is_automatic: bool = False,
    ) -> Dict[str, object]:
        ip_obj = validate_blockable_ip(ip, protected_ips=self.protected_ips)

        if self.mode in {IPSMode.DETECTION_ONLY, IPSMode.ALERT_ONLY}:
            raise PermissionError(
                f"IPS mode is {self.mode.value}; active IP blocking is disabled. Switch to MANUAL_PREVENTION or CONTROLLED_AUTOMATIC_PREVENTION."
            )

        if is_automatic and self.mode != IPSMode.CONTROLLED_AUTOMATIC_PREVENTION:
            raise PermissionError(
                f"Automatic blocking is prohibited in IPS mode {self.mode.value}."
            )

        if not is_automatic and not confirmed:
            raise ValueError("Manual IP block requires explicit confirmation (confirmed=True).")

        result = self.adapter.block_ip(str(ip_obj), reason=reason)
        expires_at = (
            datetime.now(timezone.utc) + timedelta(minutes=duration_minutes)
            if duration_minutes and duration_minutes > 0
            else None
        )
        return {
            **result,
            "reason": reason,
            "expires_at": expires_at.isoformat() if expires_at else None,
            "mode": self.mode.value,
        }

    def unblock_ip(self, ip: str, confirmed: bool = True) -> Dict[str, object]:
        if not confirmed:
            raise ValueError("Unblock requires confirmation.")
        return self.adapter.unblock_ip(ip)
