"""Packet capture, interface discovery, and packet parsing using Scapy and psutil."""

from __future__ import annotations

import ctypes
import logging
import os
import platform
import queue
import socket
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import psutil

logger = logging.getLogger(__name__)


@dataclass
class PacketRecord:
    """Normalized packet metadata extracted from a captured frame."""

    timestamp: float
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    packet_size: int
    header_len: int
    payload_len: int
    tcp_flags: Dict[str, int] = field(default_factory=dict)
    tcp_window: int = 0
    tcp_seq: int = 0
    ip_version: int = 4
    is_fragment: bool = False


def check_capture_environment() -> Dict[str, Any]:
    """Inspect OS-level packet capture prerequisites (Npcap on Windows, privileges on Windows/Linux)."""
    sys_name = platform.system()
    npcap_installed = True
    has_privileges = False
    reason: Optional[str] = None

    if sys_name == "Windows":
        sys_root = Path(os.environ.get("SystemRoot", r"C:\Windows"))
        npcap_dll = sys_root / "System32" / "Npcap" / "wpcap.dll"
        winpcap_dll = sys_root / "System32" / "wpcap.dll"
        npcap_installed = npcap_dll.exists() or winpcap_dll.exists()
        try:
            has_privileges = bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            has_privileges = False
        if not npcap_installed:
            reason = "Npcap is not installed (install Npcap with WinPcap API-compatible mode)."
        elif not has_privileges:
            reason = "Administrator privileges required for live NIC capture on Windows."
    else:
        has_privileges = hasattr(os, "geteuid") and os.geteuid() == 0
        if not has_privileges:
            reason = "Root or CAP_NET_RAW/CAP_NET_ADMIN capability required for live NIC capture on Linux."

    scapy_ok = False
    try:
        import scapy.all  # noqa: F401

        scapy_ok = True
    except Exception as exc:
        reason = f"Scapy unavailable: {exc}"

    return {
        "os": sys_name,
        "scapy_installed": scapy_ok,
        "npcap_installed": npcap_installed,
        "has_privileges": has_privileges,
        "capture_ready": scapy_ok and npcap_installed and has_privileges,
        "reason": reason,
    }


def discover_interfaces() -> List[Dict[str, Any]]:
    """Discover available network interfaces with IPv4/IPv6, MAC, status, and capture readiness."""
    interfaces: List[Dict[str, Any]] = []
    addrs = psutil.net_if_addrs()
    stats = psutil.net_if_stats()
    env = check_capture_environment()

    scapy_ifaces: List[str] = []
    scapy_descriptions: Dict[str, str] = {}
    try:
        from scapy.all import conf, get_if_list

        scapy_ifaces = list(get_if_list())
        if hasattr(conf, "ifaces"):
            for iface_obj in conf.ifaces.values():
                iface_name = getattr(iface_obj, "name", None) or getattr(iface_obj, "network_name", None)
                desc = getattr(iface_obj, "description", None)
                if iface_name and desc:
                    scapy_descriptions[str(iface_name)] = str(desc)
    except Exception as exc:
        logger.warning("Scapy interface enumeration unavailable: %s", exc)

    for name, addr_list in addrs.items():
        ipv4 = None
        ipv6 = None
        mac = None
        for addr in addr_list:
            if addr.family == socket.AF_INET:
                ipv4 = addr.address
            elif addr.family == socket.AF_INET6 and ipv6 is None:
                ipv6 = addr.address.split("%")[0]
            elif hasattr(psutil, "AF_LINK") and addr.family == psutil.AF_LINK:
                mac = addr.address

        st = stats.get(name)
        is_up = bool(st.isup) if st else False
        is_loopback = (ipv4 == "127.0.0.1") or (ipv6 == "::1") or ("loopback" in name.lower())
        scapy_avail = (name in scapy_ifaces) if scapy_ifaces else False
        if not scapy_avail and env["os"] == "Windows":
            # On Windows, Scapy often uses NPF device GUIDs while psutil uses friendly names
            scapy_avail = env["scapy_installed"] and env["npcap_installed"]

        if not env["npcap_installed"]:
            perm_status = "MISSING_NPCAP"
            unavail_reason = env["reason"]
        elif not env["has_privileges"]:
            perm_status = "MISSING_PRIVILEGES"
            unavail_reason = env["reason"]
        elif not scapy_avail:
            perm_status = "UNSUPPORTED"
            unavail_reason = f"Interface '{name}' is not supported by Scapy capture backend."
        elif not is_up:
            perm_status = "INTERFACE_DOWN"
            unavail_reason = f"Interface '{name}' is currently DOWN."
        else:
            perm_status = "OK"
            unavail_reason = None

        interfaces.append(
            {
                "name": name,
                "description": scapy_descriptions.get(name, name),
                "ipv4": ipv4,
                "ipv6": ipv6,
                "mac": mac,
                "ipv4_supported": ipv4 is not None,
                "ipv6_supported": ipv6 is not None,
                "is_up": is_up,
                "status": "UP" if is_up else "DOWN",
                "speed_mbps": int(st.speed) if st else 0,
                "is_loopback": is_loopback,
                "scapy_available": scapy_avail,
                "capture_permissions": perm_status,
                "capture_available": perm_status == "OK",
                "capture_unavailable_reason": unavail_reason,
            }
        )
    return interfaces


def parse_scapy_packet(pkt: Any) -> Optional[PacketRecord]:
    """Parse a Scapy packet safely; returns None for non-IP or malformed packets."""
    try:
        from scapy.layers.inet import ICMP, IP, TCP, UDP
        from scapy.layers.inet6 import IPv6, IPv6ExtHdrFragment

        ts = float(getattr(pkt, "time", time.time()))
        pkt_size = int(len(pkt))
        is_fragment = False

        if IP in pkt:
            ip_layer = pkt[IP]
            src_ip = str(ip_layer.src)
            dst_ip = str(ip_layer.dst)
            ip_hdr_len = int(getattr(ip_layer, "ihl", 5) or 5) * 4
            ip_version = 4
            frag_offset = int(getattr(ip_layer, "frag", 0) or 0)
            mf_flag = int(getattr(ip_layer, "flags", 0) or 0) & 0x1
            is_fragment = frag_offset > 0 or mf_flag == 1
        elif IPv6 in pkt:
            ip_layer = pkt[IPv6]
            src_ip = str(ip_layer.src)
            dst_ip = str(ip_layer.dst)
            ip_hdr_len = 40
            ip_version = 6
            is_fragment = IPv6ExtHdrFragment in pkt
        else:
            return None

        src_port = 0
        dst_port = 0
        proto = "OTHER"
        trans_hdr_len = 0
        tcp_window = 0
        tcp_seq = 0
        flags = {"FIN": 0, "SYN": 0, "RST": 0, "PSH": 0, "ACK": 0, "URG": 0, "CWE": 0, "ECE": 0}

        if TCP in pkt:
            tcp = pkt[TCP]
            proto = "TCP"
            src_port = int(tcp.sport)
            dst_port = int(tcp.dport)
            trans_hdr_len = int(getattr(tcp, "dataofs", 5) or 5) * 4
            tcp_window = int(getattr(tcp, "window", 0) or 0)
            tcp_seq = int(getattr(tcp, "seq", 0) or 0)
            flag_str = str(tcp.flags)
            flags = {
                "FIN": int("F" in flag_str),
                "SYN": int("S" in flag_str),
                "RST": int("R" in flag_str),
                "PSH": int("P" in flag_str),
                "ACK": int("A" in flag_str),
                "URG": int("U" in flag_str),
                "CWE": int("C" in flag_str),
                "ECE": int("E" in flag_str),
            }
            payload_len = max(0, len(tcp.payload))
        elif UDP in pkt:
            udp = pkt[UDP]
            proto = "UDP"
            src_port = int(udp.sport)
            dst_port = int(udp.dport)
            trans_hdr_len = 8
            payload_len = max(0, len(udp.payload))
        elif ICMP in pkt:
            proto = "ICMP"
            trans_hdr_len = 8
            payload_len = max(0, pkt_size - ip_hdr_len - trans_hdr_len)
        else:
            payload_len = max(0, pkt_size - ip_hdr_len)

        return PacketRecord(
            timestamp=ts,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            protocol=proto,
            packet_size=pkt_size,
            header_len=ip_hdr_len + trans_hdr_len,
            payload_len=payload_len,
            tcp_flags=flags,
            tcp_window=tcp_window,
            tcp_seq=tcp_seq,
            ip_version=ip_version,
            is_fragment=is_fragment,
        )
    except Exception as exc:
        logger.debug("Malformed packet skipped: %s", exc)
        return None


class PacketCaptureEngine:
    """Thread-isolated Scapy packet sniffer with bounded queue, BPF filter, pause/resume, and error reporting."""

    def __init__(self, max_queue_size: int = 10_000) -> None:
        self.max_queue_size = max(100, int(max_queue_size))
        self.packet_queue: queue.Queue[PacketRecord] = queue.Queue(maxsize=self.max_queue_size)
        self._stop_event = threading.Event()
        self._sniffer: Optional[Any] = None
        self._running = False
        self._paused = False
        self.interface: Optional[str] = None
        self.bpf_filter: Optional[str] = None
        self.started_at: Optional[float] = None
        self.packets_captured: int = 0
        self.bytes_captured: int = 0
        self.packets_dropped_overflow: int = 0
        self.kernel_dropped_packets: int = 0
        self.malformed_packets: int = 0
        self.last_error: Optional[str] = None

    @property
    def is_running(self) -> bool:
        return self._running

    @property
    def is_paused(self) -> bool:
        return self._paused

    @property
    def uptime_seconds(self) -> float:
        if self._running and self.started_at is not None:
            return max(0.0, time.time() - self.started_at)
        return 0.0

    @property
    def throughput_pps(self) -> float:
        up = self.uptime_seconds
        return round(self.packets_captured / up, 2) if up > 0 else 0.0

    @property
    def throughput_bps(self) -> float:
        up = self.uptime_seconds
        return round(self.bytes_captured / up, 2) if up > 0 else 0.0

    def reconfigure_queue(self, max_queue_size: int) -> None:
        if self._running:
            raise RuntimeError("Stop capture before changing queue capacity.")
        self.max_queue_size = max(100, int(max_queue_size))
        self.packet_queue = queue.Queue(maxsize=self.max_queue_size)

    def pause(self) -> None:
        if self._running:
            self._paused = True

    def resume(self) -> None:
        if self._running:
            self._paused = False

    def switch_interface(self, interface: str, bpf_filter: Optional[str] = None) -> None:
        """Safely switch active capture interface and/or BPF filter."""
        was_running = self._running
        if was_running:
            self.stop()
        self.start(interface=interface, bpf_filter=bpf_filter)

    def start(self, interface: str, bpf_filter: Optional[str] = None) -> None:
        if self._running:
            raise RuntimeError("Packet capture is already running.")

        ifaces = discover_interfaces()
        valid_names = {iface["name"] for iface in ifaces}
        if interface not in valid_names:
            raise ValueError(f"Interface '{interface}' not found. Available: {sorted(valid_names)}")

        env = check_capture_environment()
        if not env["npcap_installed"] or not env["has_privileges"]:
            self.last_error = str(env["reason"])
            raise PermissionError(self.last_error)

        self._stop_event.clear()
        self._paused = False
        self.interface = interface
        self.bpf_filter = bpf_filter.strip() if bpf_filter and bpf_filter.strip() else None
        self.last_error = None

        try:
            from scapy.all import AsyncSniffer

            def _on_packet(pkt: Any) -> None:
                if self._paused:
                    return
                record = parse_scapy_packet(pkt)
                if record is None:
                    self.malformed_packets += 1
                    return
                self.packets_captured += 1
                self.bytes_captured += record.packet_size
                try:
                    self.packet_queue.put_nowait(record)
                except queue.Full:
                    self.packets_dropped_overflow += 1

            sniffer_kwargs: Dict[str, Any] = {
                "iface": interface,
                "prn": _on_packet,
                "store": False,
            }
            if self.bpf_filter:
                sniffer_kwargs["filter"] = self.bpf_filter

            self._sniffer = AsyncSniffer(**sniffer_kwargs)
            self._sniffer.start()
            # Verify sniffer actually started before marking active
            time.sleep(0.05)
            if hasattr(self._sniffer, "running") and not self._sniffer.running:
                raise RuntimeError(f"Scapy sniffer failed to remain active on '{interface}'.")
            self.started_at = time.time()
            self._running = True
        except PermissionError as exc:
            self.last_error = (
                "Packet capture permission denied. On Windows install Npcap and run as Administrator; "
                "on Linux run with CAP_NET_RAW/CAP_NET_ADMIN or sudo."
            )
            self._running = False
            raise PermissionError(self.last_error) from exc
        except Exception as exc:
            self.last_error = f"Packet capture failed on '{interface}': {exc}"
            self._running = False
            raise RuntimeError(self.last_error) from exc

    def stop(self) -> None:
        self._stop_event.set()
        self._paused = False
        if self._sniffer is not None and self._running:
            try:
                self._sniffer.stop()
            except Exception as exc:
                logger.warning("Error stopping sniffer: %s", exc)
        self._sniffer = None
        self._running = False
