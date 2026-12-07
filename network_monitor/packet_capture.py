"""Packet capture, interface discovery, and packet parsing using Scapy and psutil."""

from __future__ import annotations

import logging
import queue
import socket
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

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


def discover_interfaces() -> List[Dict[str, Any]]:
    """Discover available network interfaces with addresses and operational status."""
    interfaces: List[Dict[str, Any]] = []
    addrs = psutil.net_if_addrs()
    stats = psutil.net_if_stats()

    scapy_ifaces: List[str] = []
    try:
        from scapy.all import get_if_list

        scapy_ifaces = list(get_if_list())
    except Exception as exc:
        logger.warning("Scapy interface enumeration unavailable: %s", exc)

    for name, addr_list in addrs.items():
        ipv4 = None
        mac = None
        for addr in addr_list:
            if addr.family == socket.AF_INET:
                ipv4 = addr.address
            elif hasattr(psutil, "AF_LINK") and addr.family == psutil.AF_LINK:
                mac = addr.address
        st = stats.get(name)
        is_up = bool(st.isup) if st else False
        is_loopback = (ipv4 == "127.0.0.1") or ("loopback" in name.lower())
        interfaces.append(
            {
                "name": name,
                "ipv4": ipv4,
                "mac": mac,
                "is_up": is_up,
                "speed_mbps": int(st.speed) if st else 0,
                "is_loopback": is_loopback,
                "scapy_available": (name in scapy_ifaces) if scapy_ifaces else False,
            }
        )
    return interfaces


def parse_scapy_packet(pkt: Any) -> Optional[PacketRecord]:
    """Parse a Scapy packet safely; returns None for non-IP or malformed packets."""
    try:
        from scapy.layers.inet import ICMP, IP, TCP, UDP
        from scapy.layers.inet6 import IPv6

        ts = float(getattr(pkt, "time", time.time()))
        pkt_size = int(len(pkt))

        if IP in pkt:
            ip_layer = pkt[IP]
            src_ip = str(ip_layer.src)
            dst_ip = str(ip_layer.dst)
            ip_hdr_len = int(getattr(ip_layer, "ihl", 5) or 5) * 4
        elif IPv6 in pkt:
            ip_layer = pkt[IPv6]
            src_ip = str(ip_layer.src)
            dst_ip = str(ip_layer.dst)
            ip_hdr_len = 40
        else:
            return None

        src_port = 0
        dst_port = 0
        proto = "OTHER"
        trans_hdr_len = 0
        tcp_window = 0
        flags = {"FIN": 0, "SYN": 0, "RST": 0, "PSH": 0, "ACK": 0, "URG": 0, "CWE": 0, "ECE": 0}

        if TCP in pkt:
            tcp = pkt[TCP]
            proto = "TCP"
            src_port = int(tcp.sport)
            dst_port = int(tcp.dport)
            trans_hdr_len = int(getattr(tcp, "dataofs", 5) or 5) * 4
            tcp_window = int(getattr(tcp, "window", 0) or 0)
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
        )
    except Exception as exc:
        logger.debug("Malformed packet skipped: %s", exc)
        return None


class PacketCaptureEngine:
    """Thread-isolated Scapy packet sniffer with bounded queue, pause/resume, and error reporting."""

    def __init__(self, max_queue_size: int = 10_000) -> None:
        self.max_queue_size = max_queue_size
        self.packet_queue: queue.Queue[PacketRecord] = queue.Queue(maxsize=max_queue_size)
        self._stop_event = threading.Event()
        self._sniffer: Optional[Any] = None
        self._running = False
        self._paused = False
        self.interface: Optional[str] = None
        self.packets_captured: int = 0
        self.packets_dropped_overflow: int = 0
        self.malformed_packets: int = 0
        self.last_error: Optional[str] = None

    @property
    def is_running(self) -> bool:
        return self._running

    @property
    def is_paused(self) -> bool:
        return self._paused

    def pause(self) -> None:
        if self._running:
            self._paused = True

    def resume(self) -> None:
        if self._running:
            self._paused = False

    def start(self, interface: str) -> None:
        if self._running:
            raise RuntimeError("Packet capture is already running.")

        valid_names = {iface["name"] for iface in discover_interfaces()}
        if interface not in valid_names:
            raise ValueError(f"Interface '{interface}' not found. Available: {sorted(valid_names)}")

        self._stop_event.clear()
        self._paused = False
        self.interface = interface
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
                try:
                    self.packet_queue.put_nowait(record)
                except queue.Full:
                    self.packets_dropped_overflow += 1

            self._sniffer = AsyncSniffer(iface=interface, prn=_on_packet, store=False)
            self._sniffer.start()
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
