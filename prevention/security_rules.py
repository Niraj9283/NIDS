"""Configurable security rule engine for risk scoring and IPS recommendations."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List


@dataclass
class SecurityRule:
    rule_id: str
    name: str
    description: str
    enabled: bool
    condition_type: str  # "port_scan", "high_packet_rate", "syn_flood", "critical_risk"
    threshold: float
    action: str  # "ALERT", "RECOMMEND_BLOCK"


DEFAULT_SECURITY_RULES: List[SecurityRule] = [
    SecurityRule(
        rule_id="RULE-001",
        name="High Packet Rate Flood",
        description="Flags flows exceeding 10,000 packets/sec as potential DoS/DDoS flood.",
        enabled=True,
        condition_type="high_packet_rate",
        threshold=10_000.0,
        action="RECOMMEND_BLOCK",
    ),
    SecurityRule(
        rule_id="RULE-002",
        name="SYN Flag Burst",
        description="Detects excessive SYN flags without proportional ACK activity.",
        enabled=True,
        condition_type="syn_flood",
        threshold=15.0,
        action="ALERT",
    ),
    SecurityRule(
        rule_id="RULE-003",
        name="Short Probe Port Scan Pattern",
        description="Detects ultra-short RST/SYN probes targeting distinct ports.",
        enabled=True,
        condition_type="port_scan",
        threshold=2.0,
        action="RECOMMEND_BLOCK",
    ),
]


def evaluate_security_rules(
    features: Dict[str, Any],
    rules: List[SecurityRule] | None = None,
) -> List[str]:
    """Evaluate active security rules against flow features and return triggered rule descriptions."""
    active_rules = rules if rules is not None else DEFAULT_SECURITY_RULES
    triggered: List[str] = []
    pkt_rate = float(features.get("Flow Packets/s", 0.0) or 0.0)
    syn_cnt = float(features.get("SYN Flag Count", 0.0) or 0.0)
    ack_cnt = float(features.get("ACK Flag Count", 0.0) or 0.0)
    rst_cnt = float(features.get("RST Flag Count", 0.0) or 0.0)
    tot_fwd = float(features.get("Total Fwd Packets", 0.0) or 0.0)

    for rule in active_rules:
        if not rule.enabled:
            continue
        if rule.condition_type == "high_packet_rate" and pkt_rate >= rule.threshold:
            triggered.append(f"{rule.name} ({pkt_rate:.1f} pkts/s >= {rule.threshold:.0f})")
        elif rule.condition_type == "syn_flood" and syn_cnt >= rule.threshold and ack_cnt <= 2:
            triggered.append(f"{rule.name} (SYN={syn_cnt:.0f}, ACK={ack_cnt:.0f})")
        elif rule.condition_type == "port_scan" and syn_cnt >= 1 and rst_cnt >= 1 and tot_fwd <= rule.threshold:
            triggered.append(f"{rule.name} (SYN={syn_cnt:.0f}, RST={rst_cnt:.0f})")
    return triggered
