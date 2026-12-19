"""Evidence-backed MITRE ATT&CK technique mapper distinguishing observed vs inferred vs confirmed."""

from __future__ import annotations

from typing import Any, Dict, List, Optional


def map_detection_to_mitre(
    detection_category: str,
    attack_label: str,
    features: Dict[str, float],
    rule_triggers: List[str],
    behaviour_deviations: List[str],
    related_alerts: Optional[List[int]] = None,
    analyst_confirmed_techniques: Optional[List[str]] = None,
) -> List[Dict[str, Any]]:
    """Map concrete observed evidence and classification outputs to MITRE ATT&CK techniques.

    Never marks a technique as ANALYST_CONFIRMED solely because a classifier predicted an attack label.
    """
    if detection_category in {"BENIGN", "INSUFFICIENT_DATA", "MODEL_UNAVAILABLE"}:
        return []

    confirmed_set = {t.upper() for t in (analyst_confirmed_techniques or [])}
    alerts_list = list(related_alerts or [])
    mappings: List[Dict[str, Any]] = []
    lbl = attack_label.lower()
    pkt_rate = float(features.get("Flow Packets/s", 0.0) or 0.0)
    syn_cnt = float(features.get("SYN Flag Count", 0.0) or 0.0)
    rst_cnt = float(features.get("RST Flag Count", 0.0) or 0.0)
    dst_port = int(features.get("Destination Port", 0) or 0)

    def _finalize(
        tid: str,
        tname: str,
        tactic: str,
        observed: List[str],
        inferred: List[str],
    ) -> Dict[str, Any]:
        is_confirmed = tid.upper() in confirmed_set
        if is_confirmed:
            method = "ANALYST_CONFIRMED"
            ev_type = "ANALYST_CONFIRMED"
            conf = "HIGH"
        elif observed and inferred:
            method = "OBSERVED_AND_INFERRED"
            ev_type = "OBSERVED_EVIDENCE"
            conf = "HIGH" if len(observed) >= 1 else "MEDIUM"
        elif observed:
            method = "OBSERVED_EVIDENCE"
            ev_type = "OBSERVED_EVIDENCE"
            conf = "MEDIUM"
        else:
            method = "INFERRED_TECHNIQUE"
            ev_type = "INFERRED"
            conf = "LOW"

        all_evidence = observed + inferred
        return {
            "technique_id": tid,
            "technique_name": tname,
            "tactic": tactic,
            "supporting_evidence": all_evidence,
            "observed_evidence": observed,
            "inferred_signals": inferred,
            "mapping_confidence": conf,
            "confidence_strength": conf,
            "mapping_method": method,
            "evidence_type": ev_type,
            "related_alerts": alerts_list,
            "reason": "; ".join(all_evidence),
            "reference": f"https://attack.mitre.org/techniques/{tid}/",
        }

    # T1046 - Network Service Discovery
    if "portscan" in lbl or "scan" in lbl or any("port" in r.lower() for r in rule_triggers + behaviour_deviations):
        obs, inf = [], []
        if "portscan" in lbl or "scan" in lbl:
            inf.append(f"Classifier predicted '{attack_label}' (inferred)")
        if syn_cnt >= 1 and rst_cnt >= 1:
            obs.append(f"Observed SYN={int(syn_cnt)} / RST={int(rst_cnt)} probe flags")
        for d in behaviour_deviations:
            if "port" in d.lower():
                obs.append(f"Behavioural evidence: {d}")
        mappings.append(_finalize("T1046", "Network Service Discovery", "Discovery", obs, inf))

    # T1498 - Network Denial of Service
    if any(k in lbl for k in ("ddos", "dos ", "hulk", "goldeneye", "slowloris", "slowhttptest")) or any(
        "flood" in r.lower() or "rate" in r.lower() for r in rule_triggers
    ):
        obs, inf = [], []
        if any(k in lbl for k in ("ddos", "dos", "hulk", "goldeneye", "slow")):
            inf.append(f"Classifier predicted '{attack_label}' (inferred)")
        if pkt_rate >= 1000.0:
            obs.append(f"Observed elevated packet rate ({pkt_rate:.1f} pkts/s)")
        for r in rule_triggers:
            if "flood" in r.lower() or "rate" in r.lower():
                obs.append(f"Rule trigger: {r}")
        mappings.append(_finalize("T1498", "Network Denial of Service", "Impact", obs, inf))

    # T1110 - Brute Force
    if "patator" in lbl or "brute force" in lbl:
        obs, inf = [], [f"Classifier predicted '{attack_label}' (inferred)"]
        if dst_port in {21, 22, 80, 443, 3389}:
            obs.append(f"Observed authentication/service port {dst_port}")
        mappings.append(_finalize("T1110", "Brute Force", "Credential Access", obs, inf))

    # T1190 - Exploit Public-Facing Application
    if any(k in lbl for k in ("web attack", "sql injection", "xss", "heartbleed")):
        obs = [f"Observed web service port {dst_port}"] if dst_port in {80, 443, 8080, 8443} else []
        inf = [f"Classifier predicted '{attack_label}' (inferred)"]
        mappings.append(_finalize("T1190", "Exploit Public-Facing Application", "Initial Access", obs, inf))

    # T1071 - Application Layer Protocol (Botnet C2)
    if "bot" in lbl:
        mappings.append(
            _finalize(
                "T1071",
                "Application Layer Protocol",
                "Command and Control",
                [],
                [f"Classifier predicted '{attack_label}' on port {dst_port} (inferred)"],
            )
        )

    # T1041 - Exfiltration Over C2 Channel (Infiltration)
    if "infilt" in lbl:
        mappings.append(
            _finalize(
                "T1041",
                "Exfiltration Over C2 Channel",
                "Exfiltration",
                [],
                [f"Classifier predicted '{attack_label}' pattern (inferred)"],
            )
        )

    return mappings
