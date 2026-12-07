"""Evidence-backed MITRE ATT&CK technique mapper (never assigns unsupported techniques)."""

from __future__ import annotations

from typing import Any, Dict, List


def map_detection_to_mitre(
    detection_category: str,
    attack_label: str,
    features: Dict[str, float],
    rule_triggers: List[str],
    behaviour_deviations: List[str],
) -> List[Dict[str, Any]]:
    """Map concrete observed evidence and classification outputs to MITRE ATT&CK techniques."""
    if detection_category in {"BENIGN", "INSUFFICIENT_DATA", "MODEL_UNAVAILABLE"}:
        return []

    mappings: List[Dict[str, Any]] = []
    lbl = attack_label.lower()
    pkt_rate = float(features.get("Flow Packets/s", 0.0) or 0.0)
    syn_cnt = float(features.get("SYN Flag Count", 0.0) or 0.0)
    rst_cnt = float(features.get("RST Flag Count", 0.0) or 0.0)
    dst_port = int(features.get("Destination Port", 0) or 0)

    # T1046 - Network Service Discovery
    if "portscan" in lbl or "scan" in lbl or any("port" in r.lower() for r in rule_triggers + behaviour_deviations):
        evidence = []
        if "portscan" in lbl:
            evidence.append(f"Supervised classification matched '{attack_label}' (inferred)")
        if syn_cnt >= 1 and rst_cnt >= 1:
            evidence.append(f"Observed SYN={int(syn_cnt)} / RST={int(rst_cnt)} probe flags")
        for d in behaviour_deviations:
            if "port" in d.lower():
                evidence.append(d)
        mappings.append({
            "technique_id": "T1046",
            "technique_name": "Network Service Discovery",
            "tactic": "Discovery",
            "confidence_strength": "HIGH" if len(evidence) >= 2 else "MEDIUM",
            "evidence_type": "OBSERVED_AND_INFERRED" if len(evidence) >= 2 else "INFERRED",
            "reason": "; ".join(evidence),
            "reference": "https://attack.mitre.org/techniques/T1046/",
        })

    # T1498 - Network Denial of Service
    if any(k in lbl for k in ("ddos", "dos ", "hulk", "goldeneye", "slowloris", "slowhttptest")) or any("flood" in r.lower() or "rate" in r.lower() for r in rule_triggers):
        evidence = []
        if any(k in lbl for k in ("ddos", "dos", "hulk", "goldeneye", "slow")):
            evidence.append(f"Supervised classification matched '{attack_label}' (inferred)")
        if pkt_rate >= 1000.0:
            evidence.append(f"Observed elevated packet rate ({pkt_rate:.1f} pkts/s)")
        for r in rule_triggers:
            if "flood" in r.lower() or "rate" in r.lower():
                evidence.append(f"Rule trigger: {r}")
        mappings.append({
            "technique_id": "T1498",
            "technique_name": "Network Denial of Service",
            "tactic": "Impact",
            "confidence_strength": "HIGH" if len(evidence) >= 2 else "MEDIUM",
            "evidence_type": "OBSERVED_AND_INFERRED",
            "reason": "; ".join(evidence),
            "reference": "https://attack.mitre.org/techniques/T1498/",
        })

    # T1110 - Brute Force
    if "patator" in lbl or "brute force" in lbl:
        evidence = [f"Classification matched '{attack_label}' (inferred)"]
        if dst_port in {21, 22, 80, 443, 3389}:
            evidence.append(f"Observed authentication/service port {dst_port}")
        mappings.append({
            "technique_id": "T1110",
            "technique_name": "Brute Force",
            "tactic": "Credential Access",
            "confidence_strength": "HIGH" if dst_port in {21, 22, 80, 443} else "MEDIUM",
            "evidence_type": "OBSERVED_AND_INFERRED",
            "reason": "; ".join(evidence),
            "reference": "https://attack.mitre.org/techniques/T1110/",
        })

    # T1190 - Exploit Public-Facing Application
    if any(k in lbl for k in ("web attack", "sql injection", "xss", "heartbleed")):
        mappings.append({
            "technique_id": "T1190",
            "technique_name": "Exploit Public-Facing Application",
            "tactic": "Initial Access",
            "confidence_strength": "MEDIUM",
            "evidence_type": "INFERRED",
            "reason": f"Supervised classification matched '{attack_label}' on destination port {dst_port}",
            "reference": "https://attack.mitre.org/techniques/T1190/",
        })

    # T1071 - Application Layer Protocol (Botnet C2)
    if "bot" in lbl:
        mappings.append({
            "technique_id": "T1071",
            "technique_name": "Application Layer Protocol",
            "tactic": "Command and Control",
            "confidence_strength": "MEDIUM",
            "evidence_type": "INFERRED",
            "reason": f"Classification matched '{attack_label}' on port {dst_port}",
            "reference": "https://attack.mitre.org/techniques/T1071/",
        })

    # T1041 - Exfiltration Over C2 Channel (Infiltration)
    if "infilt" in lbl:
        mappings.append({
            "technique_id": "T1041",
            "technique_name": "Exfiltration Over C2 Channel",
            "tactic": "Exfiltration",
            "confidence_strength": "LOW",
            "evidence_type": "INFERRED",
            "reason": f"Classification matched '{attack_label}' pattern",
            "reference": "https://attack.mitre.org/techniques/T1041/",
        })

    return mappings
