"""Configurable threat severity and risk score engine."""

from __future__ import annotations

from typing import Dict, List, Tuple


def compute_risk_and_severity(
    predicted_label: str,
    supervised_confidence: float,
    attack_probability: float,
    anomaly_score: float,
    repeated_events_count: int = 0,
    rule_triggers: List[str] | None = None,
) -> Tuple[int, str, str, str]:
    """Calculate deterministic risk score (0-100), severity, prediction status, and recommended action.

    Avoids treating raw model confidence alone as definitive proof of attack.
    """
    is_benign_label = predicted_label.upper() in {"BENIGN", "NORMAL"}
    rules_count = len(rule_triggers or [])

    # Base score from supervised attack probability + anomaly score
    supervised_component = (0.0 if is_benign_label else attack_probability) * 65.0
    anomaly_component = anomaly_score * 25.0
    repeat_component = min(10.0, repeated_events_count * 2.0)
    rule_component = min(15.0, rules_count * 7.5)

    raw_score = supervised_component + anomaly_component + repeat_component + rule_component
    risk_score = int(max(0, min(100, round(raw_score))))

    if is_benign_label and anomaly_score < 0.65 and rules_count == 0:
        prediction_status = "Benign"
        attack_category = "Benign"
    elif is_benign_label and (anomaly_score >= 0.65 or rules_count > 0):
        prediction_status = "Suspicious"
        attack_category = "Anomalous Traffic"
        risk_score = max(risk_score, 45)
    elif risk_score >= 70 or supervised_confidence >= 0.80:
        prediction_status = "Malicious"
        attack_category = predicted_label
    else:
        prediction_status = "Suspicious"
        attack_category = predicted_label

    if risk_score >= 85:
        severity = "CRITICAL"
        action = "Investigate source activity immediately and review IPS block recommendation"
    elif risk_score >= 65:
        severity = "HIGH"
        action = "Investigate source host, correlate alerts, and consider temporary IP block"
    elif risk_score >= 40:
        severity = "MEDIUM"
        action = "Monitor source behavior and inspect packet flow attributions"
    elif risk_score >= 20:
        severity = "LOW"
        action = "Log event and observe for repeated suspicious patterns"
    else:
        severity = "INFORMATIONAL"
        action = "No immediate action required"

    return risk_score, severity, prediction_status, action
