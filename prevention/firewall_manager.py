"""Abstract firewall interface and platform adapters with strict IP validation."""

from __future__ import annotations

import ipaddress
import logging
import platform
import shutil
import subprocess
from abc import ABC, abstractmethod
from typing import Dict, List, Optional, Set, Tuple

logger = logging.getLogger(__name__)

_RFC1918_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
)


def is_rfc1918_private(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True if ip_obj falls within RFC1918 / ULA private address space."""
    return any(ip_obj in net for net in _RFC1918_NETWORKS)


def validate_blockable_ip(
    ip_str: str,
    protected_ips: Set[str] | None = None,
    allow_private: bool = False,
    critical_ips: Set[str] | None = None,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Validate IP syntax and enforce safety rules against loopback, private, and management self-lockout."""
    try:
        ip_obj = ipaddress.ip_address(ip_str.strip())
    except ValueError as exc:
        raise ValueError(f"Invalid IP address '{ip_str}': {exc}") from exc

    if ip_obj.is_loopback:
        raise PermissionError(f"Refusing to block loopback address {ip_obj}.")
    if ip_obj.is_unspecified or ip_obj.is_multicast or ip_obj.is_link_local:
        raise PermissionError(f"Refusing to block unspecified/multicast/link-local address {ip_obj}.")
    if protected_ips and str(ip_obj) in protected_ips:
        raise PermissionError(f"Refusing to block protected management IP {ip_obj}.")
    if critical_ips and str(ip_obj) in critical_ips:
        raise PermissionError(f"Refusing to block critical infrastructure IP {ip_obj}.")
    if not allow_private and is_rfc1918_private(ip_obj):
        raise PermissionError(
            f"Refusing to block private network IP {ip_obj} without explicit private-network override."
        )
    return ip_obj


class AbstractFirewallAdapter(ABC):
    """Platform-independent firewall adapter interface."""

    adapter_name: str = "abstract"

    def is_available(self) -> Tuple[bool, str]:
        """Return (available, status_message) without executing unsafe commands."""
        return True, f"{self.adapter_name} ready"

    @abstractmethod
    def block_ip(self, ip: str, reason: str = "") -> Dict[str, object]:
        """Apply firewall block rule for validated IP."""

    @abstractmethod
    def unblock_ip(self, ip: str) -> Dict[str, object]:
        """Remove firewall block rule for validated IP."""

    @abstractmethod
    def list_rules(self) -> List[str]:
        """Return currently active SentinelX block rules."""

    def verify_block(self, ip: str) -> bool:
        """Verify that a block rule for ip is active in the firewall."""
        ip_obj = ipaddress.ip_address(ip.strip())
        target = str(ip_obj)
        return any(target in rule for rule in self.list_rules())

    def verify_unblock(self, ip: str) -> bool:
        """Verify that no block rule for ip remains active."""
        ip_obj = ipaddress.ip_address(ip.strip())
        target = str(ip_obj)
        return not any(target in rule for rule in self.list_rules())


class SimulatedFirewallAdapter(AbstractFirewallAdapter):
    """Safe in-memory firewall adapter for development, simulation mode, and non-privileged environments."""

    adapter_name = "simulated"

    def __init__(self) -> None:
        self._blocked: Dict[str, str] = {}

    def is_available(self) -> Tuple[bool, str]:
        return True, "Simulated in-memory firewall adapter ready."

    def block_ip(self, ip: str, reason: str = "") -> Dict[str, object]:
        ip_obj = validate_blockable_ip(ip, allow_private=True)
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

    def is_available(self) -> Tuple[bool, str]:
        if platform.system() != "Windows":
            return False, "Windows Defender Firewall is only available on Windows hosts."
        if shutil.which("netsh") is None:
            return False, "'netsh' executable was not found on PATH."
        return True, "Windows Defender Firewall (netsh) available."

    def block_ip(self, ip: str, reason: str = "") -> Dict[str, object]:
        ip_obj = validate_blockable_ip(ip, allow_private=True)
        ip_str = str(ip_obj)
        cmd = [
            "netsh", "advfirewall", "firewall", "add", "rule",
            f"name={self._rule_name(ip_str)}",
            "dir=in", "action=block", f"remoteip={ip_str}",
        ]
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, shell=False, timeout=10)
        except OSError as exc:
            raise RuntimeError(f"Windows Firewall adapter unavailable: {exc}") from exc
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
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, shell=False, timeout=10)
        except OSError as exc:
            raise RuntimeError(f"Windows Firewall adapter unavailable: {exc}") from exc
        if res.returncode != 0:
            raise PermissionError(f"Windows Firewall unblock failed: {res.stderr or res.stdout}")
        return {"removed": True, "adapter": self.adapter_name, "ip": ip_str, "simulated": False}

    def list_rules(self) -> List[str]:
        try:
            res = subprocess.run(
                ["netsh", "advfirewall", "firewall", "show", "rule", "name=all"],
                capture_output=True, text=True, shell=False, timeout=10,
            )
        except OSError:
            return []
        return [line.strip() for line in res.stdout.splitlines() if "SentinelX_Block_" in line]


class LinuxFirewallAdapter(AbstractFirewallAdapter):
    """Linux firewall adapter supporting nftables, iptables, and ufw (requires root/sudo)."""

    adapter_name = "linux_firewall"

    def __init__(self, backend: Optional[str] = None) -> None:
        self.backend = backend or self._detect_backend()

    @staticmethod
    def _detect_backend() -> str:
        for tool in ("nft", "iptables", "ufw"):
            if shutil.which(tool) is not None:
                return tool
        return "ufw"

    def is_available(self) -> Tuple[bool, str]:
        if platform.system() != "Linux":
            return False, "Linux firewall adapter is only available on Linux hosts."
        if shutil.which(self.backend) is None:
            return False, f"Linux firewall tool '{self.backend}' is not installed."
        return True, f"Linux firewall ({self.backend}) available."

    def block_ip(self, ip: str, reason: str = "") -> Dict[str, object]:
        ip_obj = validate_blockable_ip(ip, allow_private=True)
        ip_str = str(ip_obj)
        if self.backend == "nft":
            cmd = ["nft", "add", "rule", "inet", "filter", "input", "ip", "saddr", ip_str, "drop"]
        elif self.backend == "iptables":
            tool = "ip6tables" if ip_obj.version == 6 else "iptables"
            cmd = [tool, "-I", "INPUT", "-s", ip_str, "-j", "DROP"]
        else:
            cmd = ["ufw", "deny", "from", ip_str]

        try:
            res = subprocess.run(cmd, capture_output=True, text=True, shell=False, timeout=10)
        except OSError as exc:
            raise RuntimeError(f"Linux firewall adapter ({self.backend}) unavailable: {exc}") from exc
        if res.returncode != 0:
            raise PermissionError(f"Linux {self.backend} block failed: {res.stderr or res.stdout}")
        return {"applied": True, "adapter": self.adapter_name, "backend": self.backend, "ip": ip_str, "simulated": False}

    def unblock_ip(self, ip: str) -> Dict[str, object]:
        ip_obj = ipaddress.ip_address(ip.strip())
        ip_str = str(ip_obj)
        if self.backend == "nft":
            cmd = ["nft", "flush", "chain", "inet", "filter", "input"]
        elif self.backend == "iptables":
            tool = "ip6tables" if ip_obj.version == 6 else "iptables"
            cmd = [tool, "-D", "INPUT", "-s", ip_str, "-j", "DROP"]
        else:
            cmd = ["ufw", "delete", "deny", "from", ip_str]

        try:
            res = subprocess.run(cmd, capture_output=True, text=True, shell=False, timeout=10)
        except OSError as exc:
            raise RuntimeError(f"Linux firewall adapter ({self.backend}) unavailable: {exc}") from exc
        if res.returncode != 0:
            raise PermissionError(f"Linux {self.backend} unblock failed: {res.stderr or res.stdout}")
        return {"removed": True, "adapter": self.adapter_name, "backend": self.backend, "ip": ip_str, "simulated": False}

    def list_rules(self) -> List[str]:
        if self.backend == "nft":
            cmd = ["nft", "list", "ruleset"]
        elif self.backend == "iptables":
            cmd = ["iptables", "-L", "INPUT", "-n"]
        else:
            cmd = ["ufw", "status"]
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, shell=False, timeout=10)
        except OSError:
            return []
        return [line.strip() for line in res.stdout.splitlines() if "DROP" in line or "DENY" in line or "drop" in line]


def create_firewall_adapter(mode: str = "simulated") -> AbstractFirewallAdapter:
    if mode == "simulated":
        return SimulatedFirewallAdapter()
    if mode == "windows":
        return WindowsFirewallAdapter()
    if mode == "linux":
        return LinuxFirewallAdapter()
    if mode == "auto":
        return WindowsFirewallAdapter() if platform.system() == "Windows" else LinuxFirewallAdapter()
    raise ValueError(f"Unsupported firewall adapter '{mode}'.")
