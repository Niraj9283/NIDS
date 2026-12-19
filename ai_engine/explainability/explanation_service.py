"""Human-readable explanation generator grounded in real SHAP values, feature values, and rules."""

from __future__ import annotations

from typing import Any, Dict, List, Optional


_FEATURE_DESCRIPTIONS: Dict[str, str] = {
    "Destination Port": "target destination port",
    "Flow Duration": "flow duration",
    "Total Fwd Packets": "forward packet count",
    "Total Backward Packets": "backward packet count",
    "Total Length of Fwd Packets": "forward byte volume",
    "Total Length of Bwd Packets": "backward byte volume",
    "Flow Bytes/s": "flow byte rate",
    "Flow Packets/s": "flow packet transmission rate",
    "Fwd Packets/s": "forward packet transmission rate",
    "Bwd Packets/s": "backward packet transmission rate",
    "Flow IAT Mean": "mean inter-arrival time",
    "Flow IAT Std": "inter-arrival time variance",
    "Packet Length Mean": "average packet length",
    "Packet Length Std": "packet length dispersion",
    "SYN Flag Count": "TCP SYN flag frequency",
    "ACK Flag Count": "TCP ACK flag frequency",
    "RST Flag Count": "TCP RST flag frequency",
    "PSH Flag Count": "TCP PSH flag frequency",
    "FIN Flag Count": "TCP FIN flag frequency",
    "Init_Win_bytes_forward": "initial forward TCP window size",
    "Init_Win_bytes_backward": "initial backward TCP window size",
    "Average Packet Size": "overall packet size",
}


def generate_human_explanation(
    shap_contributions: List[Dict[str, Any]],
    raw_features: Dict[str, Any],
    prediction: str,
    anomaly_score: float,
    rule_triggers: Optional[List[str]] = None,
    confidence: Optional[float] = None,
    explanation_method: str = "shap_tree_explainer",
    limitation: Optional[str] = None,
) -> Dict[str, Any]:
    """Generate structured and human-readable reasons strictly from real model outputs."""
    reasons: List[str] = []
    positive_contributions: List[Dict[str, Any]] = []
    negative_contributions: List[Dict[str, Any]] = []
    enriched_top: List[Dict[str, Any]] = []

    for item in shap_contributions:
        feat = item["feature"]
        shap_val = float(item["shap_value"])
        raw_val = raw_features.get(feat)
        enriched = {
            **item,
            "feature_value": round(float(raw_val), 4) if isinstance(raw_val, (int, float)) else raw_val,
        }
        enriched_top.append(enriched)
        if shap_val >= 0:
            positive_contributions.append(enriched)
        else:
            negative_contributions.append(enriched)

    for item in enriched_top[:5]:
        feat = item["feature"]
        shap_val = item["shap_value"]
        scaled = item["scaled_value"]
        raw_val = item.get("feature_value")
        desc = _FEATURE_DESCRIPTIONS.get(feat, feat)
        impact = "elevated" if scaled > 0.5 else ("unusually low" if scaled < -0.5 else "atypical")
        if raw_val is not None:
            reasons.append(
                f"{desc.capitalize()} ({feat}={raw_val:.3g}) contributed {shap_val:+.4f} SHAP impact ({impact})."
                if isinstance(raw_val, (int, float))
                else f"{desc.capitalize()} ({feat}={raw_val}) contributed {shap_val:+.4f} SHAP impact."
            )
        else:
            reasons.append(f"{desc.capitalize()} ({feat}) contributed {shap_val:+.4f} SHAP impact ({impact}).")

    if anomaly_score >= 0.5:
        reasons.append(
            f"Autoencoder reconstruction anomaly score is elevated ({anomaly_score:.3f}), indicating deviation from normal traffic baseline."
        )

    for rule in (rule_triggers or []):
        reasons.append(f"Security rule matched: {rule}.")

    default_limitation = (
        "Explanations reflect local feature attributions on preprocessed flow statistics; "
        "non-XGBoost ensemble members do not produce TreeExplainer SHAP values."
    )
    return {
        "summary": (
            f"Classified as {prediction} based on {len(enriched_top)} top SHAP attributions."
            if enriched_top
            else f"Classified as {prediction}; SHAP feature attributions unavailable."
        ),
        "model_prediction": prediction,
        "confidence": confidence,
        "explanation_method": explanation_method if enriched_top else "unavailable",
        "reasons": reasons,
        "top_features": enriched_top,
        "positive_contributions": positive_contributions,
        "negative_contributions": negative_contributions,
        "limitations": limitation or default_limitation,
    }
