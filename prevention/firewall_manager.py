"""Abstract firewall interface and platform adapters with strict IP validation."""

from __future__ import annotations

import ipaddress
import logging
import platform
import subprocess
from abc import ABC, abstractmethod
from typing import Dict, List, Set

logger = logging.getLogger(__name__)


def validate_blockable_ip(
    ip_str: str,
    protected_ips: Set[str] | None = None,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Validate IP syntax and enforce safety rules against loopback/self-lockout."""
    try:
        ip_obj = ipaddress.ip_address(ip_str.strip())
    except ValueError as exc:
        raise ValueError(f"Invalid IP address '{ip_str}': {exc}") from exc

    if ip_obj.is_loopback:
        raise PermissionError(f"Refusing to block loopback address {ip_obj}.")
    if ip_obj.is_unspecified or ip_obj.is_multicast:
        raise PermissionError(f"Refusing to block unspecified/multicast address {ip_obj}.")
    if protected_ips and str(ip_obj) in protected_ips:
        raise PermissionError(f"Refusing to block protected management IP {ip_obj}.")
    return ip_obj


class AbstractFirewallAdapter(ABC):
    """Platform-independent firewall adapter interface."""

    adapter_name: str = "abstract"

    @abstractmethod
    def block_ip(self, ip: str, reason: str = "") -> Dict[str, object]:
        """Apply firewall block rule for validated IP."""

    @abstractmethod
    def unblock_ip(self, ip: str) -> Dict[str, object]:
        """Remove firewall block rule for validated IP."""

    @abstractmethod
    def list_rules(self) -> List[str]:
        """Return currently active SentinelX block rules."""


class SimulatedFirewallAdapter(AbstractFirewallAdapter):
    """Safe in-memory firewall adapter for development and non-privileged environments."""

    adapter_name = "simulated"

    def __init__(self) -> None:
        self._blocked: Dict[str, str] = {}

    def block_ip(self, ip: str, reason: str = "") -> Dict[str, object]:
        ip_obj = validate_blockable_ip(ip)
        self._blocked[str(ip_obj)] = reason
        logger.info("[SimulatedFirewall] Blocked IP %s (reason=%s)", ip_obj, reason)
        return {"applied": True, "adapter": self.adapter_name, "ip": str(ip_obj), "simulated": True}

    def unblock_ip(self, ip: str) -> Dict[str, object]:
        ip_obj = ipaddress.ip_address(ip.strip())
        existed = str(ip_obj) in self._blocked
        self._blocked.pop(str(ip_obj), None)
        logger.info("[SimulatedFirewall] Unblocked IP %s", ip_obj)
        return {"removed": existed, "adapter": self.adapter_name, "ip": str(ip_obj), "simulated": True}

    def list_rules(self) -> List[str]:
        return list(self._blocked.keys())


class WindowsFirewallAdapter(AbstractFirewallAdapter):
    """Windows Defender Firewall adapter via netsh (requires Administrator privileges)."""

    adapter_name = "windows_netsh"

    @staticmethod
    def _rule_name(ip_str: str) -> str:
        return f"SentinelX_Block_{ip_str.replace(':', '_')}"

    def block_ip(self, ip: str, reason: str = "") -> Dict[str, object]:
        ip_obj = validate_blockable_ip(ip)
        ip_str = str(ip_obj)
        cmd = [
            "netsh", "advfirewall", "firewall", "add", "rule",
            f"name={self._rule_name(ip_str)}",
            "dir=in", "action=block", f"remoteip={ip_str}",
        ]
        res = subprocess.run(cmd, capture_output=True, text=True, shell=False, timeout=10)
        if res.returncode != 0:
            raise PermissionError(f"Windows Firewall rule failed (admin privileges required): {res.stderr or res.stdout}")
        return {"applied": True, "adapter": self.adapter_name, "ip": ip_str, "simulated": False}

    def unblock_ip(self, ip: str) -> Dict[str, object]:
        ip_obj = ipaddress.ip_address(ip.strip())
        ip_str = str(ip_obj)
        cmd = [
            "netsh", "advfirewall", "firewall", "delete", "rule",
            f"name={self._rule_name(ip_str)}",
        ]
        res = subprocess.run(cmd, capture_output=True, text=True, shell=False, timeout=10)
        if res.returncode != 0:
            raise PermissionError(f"Windows Firewall unblock failed: {res.stderr or res.stdout}")
        return {"removed": True, "adapter": self.adapter_name, "ip": ip_str, "simulated": False}

    def list_rules(self) -> List[str]:
        res = subprocess.run(
            ["netsh", "advfirewall", "firewall", "show", "rule", "name=all"],
            capture_output=True, text=True, shell=False, timeout=10,
        )
        return [line.strip() for line in res.stdout.splitlines() if "SentinelX_Block_" in line]


class LinuxFirewallAdapter(AbstractFirewallAdapter):
    """Linux UFW firewall adapter (requires root/sudo privileges)."""

    adapter_name = "linux_ufw"

    def block_ip(self, ip: str, reason: str = "") -> Dict[str, object]:
        ip_obj = validate_blockable_ip(ip)
        ip_str = str(ip_obj)
        res = subprocess.run(["ufw", "deny", "from", ip_str], capture_output=True, text=True, shell=False, timeout=10)
        if res.returncode != 0:
            raise PermissionError(f"Linux UFW block failed: {res.stderr or res.stdout}")
        return {"applied": True, "adapter": self.adapter_name, "ip": ip_str, "simulated": False}

    def unblock_ip(self, ip: str) -> Dict[str, object]:
        ip_obj = ipaddress.ip_address(ip.strip())
        ip_str = str(ip_obj)
        res = subprocess.run(["ufw", "delete", "deny", "from", ip_str], capture_output=True, text=True, shell=False, timeout=10)
        if res.returncode != 0:
            raise PermissionError(f"Linux UFW unblock failed: {res.stderr or res.stdout}")
        return {"removed": True, "adapter": self.adapter_name, "ip": ip_str, "simulated": False}

    def list_rules(self) -> List[str]:
        res = subprocess.run(["ufw", "status"], capture_output=True, text=True, shell=False, timeout=10)
        return [line.strip() for line in res.stdout.splitlines() if "DENY" in line]


def create_firewall_adapter(mode: str = "simulated") -> AbstractFirewallAdapter:
    if mode == "simulated":
        return SimulatedFirewallAdapter()
    if mode == "windows":
        return WindowsFirewallAdapter()
    if mode == "linux":
        return LinuxFirewallAdapter()
    if mode == "auto":
        return WindowsFirewallAdapter() if platform.system() == "Windows" else LinuxFirewallAdapter()
    raise ValueError(f"Unknown firewall adapter mode: {mode}")
