"""Central Hybrid AI Detection Engine orchestrating preprocessing, 5 models, SHAP, MITRE, and drift."""

from __future__ import annotations

import math
import time
from typing import Any, Dict, List, Optional

import numpy as np
import pandas as pd

from ai_engine.calibration import TemperatureScaler
from ai_engine.explainability.explanation_service import generate_human_explanation
from ai_engine.explainability.mitre_mapper import map_detection_to_mitre
from ai_engine.models.base import infer_unified
from ai_engine.risk_scoring import calculate_hybrid_risk


class HybridDetectionEngine:
    """Stateless inference orchestrator operating on loaded models and preprocessing pipeline."""

    def infer(
        self,
        features: Dict[str, float],
        pipeline: Any,
        models: Dict[str, Any],
        weights: Dict[str, float],
        shap_explainer: Optional[Any] = None,
        rule_triggers: Optional[List[str]] = None,
        behaviour_deviations: Optional[List[str]] = None,
        repeated_events_count: int = 0,
    ) -> Dict[str, Any]:
        if pipeline is None or not any(
            models.get(k) is not None for k in ("xgboost", "ft_transformer", "lstm")
        ):
            return {
                "detection_category": "MODEL_UNAVAILABLE",
                "prediction": "ModelUnavailable",
                "attack_category": "Unclassified",
                "confidence": 0.0,
                "anomaly_score": 0.0,
                "isolation_forest_score": 0.0,
                "risk_score": 0,
                "severity": "INFORMATIONAL",
                "recommended_action": "Train AI models before running detection.",
                "explanation": {"summary": "No trained supervised models available.", "reasons": [], "top_features": []},
                "model_breakdown": {},
                "mitre_mappings": [],
            }

        # Validate feature completeness before inference
        if not features or len(features) < 5:
            return {
                "detection_category": "INSUFFICIENT_DATA",
                "prediction": "InsufficientData",
                "attack_category": "Unclassified",
                "confidence": 0.0,
                "anomaly_score": 0.0,
                "isolation_forest_score": 0.0,
                "risk_score": 0,
                "severity": "INFORMATIONAL",
                "recommended_action": "Flow lacked minimum required features for inference.",
                "explanation": {"summary": "Insufficient flow features supplied.", "reasons": [], "top_features": []},
                "model_breakdown": {},
                "mitre_mappings": [],
            }

        df_in = pd.DataFrame([features])
        try:
            pipeline.validate_input(df_in, min_matched_features=5)
        except ValueError as exc:
            return {
                "detection_category": "INSUFFICIENT_DATA",
                "prediction": "InsufficientData",
                "attack_category": "Unclassified",
                "confidence": 0.0,
                "anomaly_score": 0.0,
                "isolation_forest_score": 0.0,
                "risk_score": 0,
                "severity": "INFORMATIONAL",
                "recommended_action": str(exc),
                "explanation": {"summary": str(exc), "reasons": [], "top_features": []},
                "model_breakdown": {},
                "mitre_mappings": [],
            }

        X_scaled = pipeline.transform_features(df_in)
        class_names: List[str] = pipeline.label_encoder.classes_
        benign_idx = class_names.index("BENIGN") if "BENIGN" in class_names else 0
        calibrator = TemperatureScaler(temperature=1.0)

        model_probs: Dict[str, np.ndarray] = {}
        model_breakdown: Dict[str, Dict[str, Any]] = {}

        for name in ("xgboost", "ft_transformer", "lstm"):
            mod = models.get(name)
            unified = infer_unified(name, mod, X_scaled, class_names)
            if not unified.model_available or unified.class_probabilities is None:
                continue
            probs = np.array([unified.class_probabilities.get(c, 0.0) for c in class_names], dtype=np.float64)
            probs = calibrator.calibrate(probs)
            model_probs[name] = probs
            model_breakdown[name] = {
                **unified.to_dict(),
                "confidence": unified.confidence_score,
                "attack_probability": round(float(1.0 - probs[benign_idx]), 4),
                "latency_ms": unified.inference_latency_ms,
            }

        if not model_probs:
            return {
                "detection_category": "MODEL_UNAVAILABLE",
                "prediction": "ModelUnavailable",
                "attack_category": "Unclassified",
                "confidence": 0.0,
                "anomaly_score": 0.0,
                "isolation_forest_score": 0.0,
                "risk_score": 0,
                "severity": "INFORMATIONAL",
                "recommended_action": "All supervised models failed or are unavailable.",
                "explanation": {"summary": "Supervised models unavailable.", "reasons": [], "top_features": []},
                "model_breakdown": model_breakdown,
                "mitre_mappings": [],
            }

        weight_sum = sum(weights.get(k, 0.0) for k in model_probs) or 1.0
        ensemble_probs = np.zeros(len(class_names), dtype=np.float64)
        for name, probs in model_probs.items():
            ensemble_probs += (weights.get(name, 0.0) / weight_sum) * probs

        pred_idx = int(np.argmax(ensemble_probs))
        predicted_label = class_names[pred_idx] if pred_idx < len(class_names) else str(pred_idx)
        confidence = float(ensemble_probs[pred_idx])
        attack_prob = float(1.0 - ensemble_probs[benign_idx])

        # Shannon entropy normalized uncertainty [0, 1]
        eps = 1e-12
        entropy = -float(np.sum(ensemble_probs * np.log(np.clip(ensemble_probs, eps, 1.0))))
        max_entropy = math.log(max(2, len(class_names)))
        uncertainty = round(min(1.0, entropy / max_entropy), 4)

        ae_score = 0.0
        ae_mod = models.get("autoencoder")
        ae_unified = infer_unified("autoencoder", ae_mod, X_scaled, class_names)
        if ae_unified.model_available and ae_unified.anomaly_score is not None:
            ae_score = float(ae_unified.anomaly_score)
            model_breakdown["autoencoder"] = {
                **ae_unified.to_dict(),
                "threshold": ae_mod.threshold_,
                "is_anomaly": ae_score >= 0.5,
                "latency_ms": ae_unified.inference_latency_ms,
            }

        if_score = 0.0
        if_mod = models.get("isolation_forest")
        if_unified = infer_unified("isolation_forest", if_mod, X_scaled, class_names)
        if if_unified.model_available and if_unified.anomaly_score is not None:
            if_score = float(if_unified.anomaly_score)
            model_breakdown["isolation_forest"] = {
                **if_unified.to_dict(),
                "threshold": if_mod.threshold_,
                "is_anomaly": if_score >= 0.5,
                "latency_ms": if_unified.inference_latency_ms,
            }

        risk_score, severity, detection_category, recommended_action = calculate_hybrid_risk(
            predicted_label=predicted_label,
            supervised_confidence=confidence,
            attack_probability=attack_prob,
            ae_anomaly_score=ae_score,
            iforest_anomaly_score=if_score,
            repeated_events_count=repeated_events_count,
            rule_triggers=rule_triggers,
            behaviour_deviations=behaviour_deviations,
            uncertainty=uncertainty,
        )

        # Map to clean UI status + category
        if detection_category == "KNOWN_ATTACK":
            prediction_status = "Malicious" if risk_score >= 65 or confidence >= 0.80 else "Suspicious"
            attack_category = predicted_label
        elif detection_category == "SUSPICIOUS_UNKNOWN":
            prediction_status = "Suspicious"
            attack_category = "Unknown Anomalous Traffic"
        elif detection_category == "REQUIRES_INVESTIGATION":
            prediction_status = "Suspicious"
            attack_category = f"Ambiguous ({predicted_label})"
        else:
            prediction_status = "Benign"
            attack_category = "Benign"

        shap_contribs: List[Dict[str, Any]] = []
        shap_method = "unavailable"
        shap_limitation: Optional[str] = None
        if shap_explainer is not None:
            try:
                if hasattr(shap_explainer, "explain_with_metadata"):
                    shap_meta = shap_explainer.explain_with_metadata(
                        X_scaled[0], predicted_class_idx=pred_idx, top_k=8, model_name="xgboost"
                    )
                    shap_contribs = shap_meta.get("contributions", [])
                    shap_method = shap_meta.get("method", "shap_tree_explainer")
                    shap_limitation = shap_meta.get("limitation")
                else:
                    shap_contribs = shap_explainer.explain_instance(
                        X_scaled[0], predicted_class_idx=pred_idx, top_k=8
                    )
                    shap_method = "shap_tree_explainer"
            except Exception:
                shap_contribs = []
                shap_method = "shap_failed"
                shap_limitation = "SHAP explanation failed; no fabricated attributions generated."

        explanation = generate_human_explanation(
            shap_contributions=shap_contribs,
            raw_features=features,
            prediction=f"{detection_category} ({attack_category})",
            anomaly_score=max(ae_score, if_score),
            rule_triggers=rule_triggers,
            confidence=round(confidence, 4),
            explanation_method=shap_method,
            limitation=shap_limitation,
        )
        explanation["uncertainty"] = uncertainty

        mitre_mappings = map_detection_to_mitre(
            detection_category=detection_category,
            attack_label=attack_category,
            features=features,
            rule_triggers=rule_triggers or [],
            behaviour_deviations=behaviour_deviations or [],
        )

        return {
            "detection_category": detection_category,
            "prediction": prediction_status,
            "attack_category": attack_category,
            "confidence": round(confidence, 4),
            "uncertainty": uncertainty,
            "anomaly_score": round(ae_score, 4),
            "isolation_forest_score": round(if_score, 4),
            "risk_score": risk_score,
            "severity": severity,
            "recommended_action": recommended_action,
            "explanation": explanation,
            "model_breakdown": model_breakdown,
            "mitre_mappings": mitre_mappings,
        }


hybrid_engine = HybridDetectionEngine()
