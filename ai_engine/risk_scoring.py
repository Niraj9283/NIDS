"""Documented hybrid risk scoring engine combining supervised, anomaly, rule, and behavioural signals."""

from __future__ import annotations

from typing import List, Tuple


def calculate_hybrid_risk(
    predicted_label: str,
    supervised_confidence: float,
    attack_probability: float,
    ae_anomaly_score: float,
    iforest_anomaly_score: float,
    repeated_events_count: int = 0,
    rule_triggers: List[str] | None = None,
    behaviour_deviations: List[str] | None = None,
    uncertainty: float | None = None,
) -> Tuple[int, str, str, str]:
    """Compute (risk_score, severity, detection_category, recommended_action).

    Detection categories:
    - BENIGN
    - KNOWN_ATTACK
    - SUSPICIOUS_UNKNOWN
    - REQUIRES_INVESTIGATION (confidence-based abstention / model disagreement)

    An anomaly score alone never triggers KNOWN_ATTACK; unknown threats require corroborating
    anomaly/uncertainty/behavioural evidence.
    """
    is_benign_label = predicted_label.upper() in {"BENIGN", "NORMAL"}
    rules_cnt = len(rule_triggers or [])
    behav_cnt = len(behaviour_deviations or [])

    # Combined anomaly evidence from Autoencoder (0.6) + Isolation Forest (0.4)
    combined_anomaly = 0.6 * ae_anomaly_score + 0.4 * iforest_anomaly_score
    eff_uncertainty = uncertainty if uncertainty is not None else (1.0 - supervised_confidence)

    supervised_pts = (0.0 if is_benign_label else attack_probability) * 60.0
    anomaly_pts = combined_anomaly * 25.0
    repeat_pts = min(8.0, repeated_events_count * 1.5)
    rule_pts = min(12.0, rules_cnt * 6.0)
    behav_pts = min(10.0, behav_cnt * 5.0)

    raw_score = supervised_pts + anomaly_pts + repeat_pts + rule_pts + behav_pts
    risk_score = int(max(0, min(100, round(raw_score))))

    # Determine evidence-backed detection category
    corroborated_anomaly = (
        (ae_anomaly_score >= 0.60 and iforest_anomaly_score >= 0.55)
        or (combined_anomaly >= 0.65 and (rules_cnt > 0 or behav_cnt > 0 or eff_uncertainty >= 0.35))
    )

    if not is_benign_label and (supervised_confidence >= 0.55 or attack_probability >= 0.50):
        detection_category = "KNOWN_ATTACK"
    elif corroborated_anomaly or (is_benign_label and rules_cnt > 0 and combined_anomaly >= 0.45):
        detection_category = "SUSPICIOUS_UNKNOWN"
        risk_score = max(risk_score, 45)
    elif (not is_benign_label and supervised_confidence < 0.55) or (
        0.35 <= attack_probability < 0.50 and eff_uncertainty >= 0.40
    ):
        # Confidence-based abstention: ambiguous prediction requires human/analyst review
        detection_category = "REQUIRES_INVESTIGATION"
        risk_score = max(risk_score, 40)
    else:
        detection_category = "BENIGN"

    if risk_score >= 85:
        severity = "CRITICAL"
        action = "Investigate immediately, inspect SHAP/MITRE evidence, and review IPS block approval"
    elif risk_score >= 65:
        severity = "HIGH"
        action = "Escalate to incident investigation and monitor host traffic windows"
    elif risk_score >= 40:
        severity = "MEDIUM"
        action = "Review feature attributions and correlate against behavioural baseline"
    elif risk_score >= 20:
        severity = "LOW"
        action = "Log telemetry event and observe for repeated occurrences"
    else:
        severity = "INFORMATIONAL"
        action = "No immediate action required"

    return risk_score, severity, detection_category, action
