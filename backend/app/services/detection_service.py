"""Central Hybrid AI Detection Service connecting AI Engine, Behaviour/Drift, MITRE, and DB persistence."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional

from sqlalchemy.orm import Session

from ai_engine.drift_detection import ADWINStreamMonitor, BehaviouralWindowAnalyzer
from ai_engine.hybrid_detection import hybrid_engine
from backend.app.config import get_settings
from backend.app.database import models
from backend.app.services.alert_service import alert_to_dict, create_alert_if_needed
from backend.app.services.model_manager import model_manager
from prevention.security_rules import SecurityRule, evaluate_security_rules

behaviour_analyzer = BehaviouralWindowAnalyzer()
drift_monitor = ADWINStreamMonitor()


class ModelUnavailableError(RuntimeError):
    """Raised when no trained AI models are available for inference."""


class HybridDetectionService:
    """Runs preprocessing, multi-model inference, behavioural/drift tracking, MITRE mapping, and persistence."""

    @staticmethod
    def _validate_models_ready() -> None:
        if not model_manager.any_supervised_ready():
            raise ModelUnavailableError(
                "No trained AI detection models are loaded. Train models before running inference."
            )

    def predict_and_persist(
        self,
        db: Session,
        source_ip: str,
        destination_ip: str,
        source_port: int,
        destination_port: int,
        protocol: str,
        features: Dict[str, float],
        session_id: Optional[int] = None,
        packet_count: int = 1,
        total_bytes: int = 0,
        duration_us: float = 0.0,
        is_synthetic_sample: bool = False,
        persist_predictions: bool = True,
    ) -> Dict[str, Any]:
        self._validate_models_ready()
        settings = get_settings()

        one_hour_ago = datetime.now(timezone.utc) - timedelta(hours=1)
        repeated_count = (
            db.query(models.IntrusionLog)
            .filter(
                models.IntrusionLog.source_ip == source_ip,
                models.IntrusionLog.prediction != "Benign",
                models.IntrusionLog.detected_at >= one_hour_ago,
            )
            .count()
        )

        db_rules = (
            db.query(models.SecurityRuleRecord)
            .filter(models.SecurityRuleRecord.is_enabled == True)  # noqa: E712
            .all()
        )
        rules = [
            SecurityRule(
                rule_id=r.rule_code,
                name=r.name,
                description=r.description,
                enabled=r.is_enabled,
                condition_type=r.condition_type,
                threshold=r.threshold,
                action=r.action,
            )
            for r in db_rules
        ]
        rule_triggers = evaluate_security_rules(features, rules=rules if rules else None)
        host_behav = behaviour_analyzer.host_summary(source_ip, window_key="1m")

        ai_out = hybrid_engine.infer(
            features=features,
            pipeline=model_manager.pipeline,
            models={
                "xgboost": model_manager.xgboost,
                "ft_transformer": model_manager.ft_transformer,
                "lstm": model_manager.lstm,
                "autoencoder": model_manager.autoencoder,
                "isolation_forest": model_manager.isolation_forest,
            },
            weights={
                "xgboost": settings.DETECTION_WEIGHT_XGBOOST,
                "ft_transformer": settings.DETECTION_WEIGHT_FT_TRANSFORMER,
                "lstm": settings.DETECTION_WEIGHT_LSTM,
            },
            shap_explainer=model_manager.shap_explainer,
            rule_triggers=rule_triggers,
            behaviour_deviations=host_behav.get("deviation_flags", []),
            repeated_events_count=repeated_count,
        )

        # Record flow into multi-window behavioural analyzer & upsert host baseline
        updated_host = behaviour_analyzer.record_flow(
            source_ip=source_ip,
            destination_ip=destination_ip,
            destination_port=destination_port,
            protocol=protocol,
            features=features,
            suspicious=(ai_out["detection_category"] != "BENIGN"),
        )
        baseline_rec = (
            db.query(models.BehaviourBaseline)
            .filter(models.BehaviourBaseline.host_ip == source_ip)
            .first()
        )
        if baseline_rec is None:
            db.add(
                models.BehaviourBaseline(
                    host_ip=source_ip,
                    avg_packet_rate=updated_host["baseline_pkt_rate"],
                    avg_byte_rate=float(features.get("Flow Bytes/s", 0.0) or 0.0),
                    unique_ports_seen=updated_host["unique_destination_ports"],
                    flow_count=1,
                    deviation_flags_json=updated_host["deviation_flags"],
                )
            )
        else:
            baseline_rec.avg_packet_rate = updated_host["baseline_pkt_rate"]
            baseline_rec.unique_ports_seen = max(
                baseline_rec.unique_ports_seen, updated_host["unique_destination_ports"]
            )
            baseline_rec.flow_count += 1
            baseline_rec.deviation_flags_json = updated_host["deviation_flags"]

        # Update ADWIN drift detector on anomaly score & packet rate
        for m_name, m_val in (
            ("autoencoder_anomaly_score", ai_out["anomaly_score"]),
            ("isolation_forest_score", ai_out["isolation_forest_score"]),
            ("risk_score_normalized", ai_out["risk_score"] / 100.0),
        ):
            sig = drift_monitor.update(m_name, m_val)
            if sig is not None:
                db.add(
                    models.DriftEvent(
                        metric_name=sig.metric_name,
                        baseline_mean=sig.baseline_mean,
                        recent_mean=sig.recent_mean,
                        z_score=sig.z_score,
                        sample_count=sig.sample_count,
                        message=sig.message,
                    )
                )

        flow_record = models.NetworkFlow(
            session_id=session_id,
            source_ip=source_ip,
            destination_ip=destination_ip,
            source_port=source_port,
            destination_port=destination_port,
            protocol=protocol,
            packet_count=packet_count,
            total_bytes=total_bytes,
            duration_us=duration_us or float(features.get("Flow Duration", 0.0)),
            is_synthetic_sample=is_synthetic_sample,
            features_json={k: float(v) for k, v in list(features.items())[:30]},
        )
        db.add(flow_record)
        db.flush()

        model_breakdown = ai_out["model_breakdown"]
        if persist_predictions:
            for m_name, m_info in model_breakdown.items():
                db.add(
                    models.ModelPrediction(
                        flow_id=flow_record.id,
                        model_name=m_name,
                        predicted_label=m_info.get(
                            "predicted_class",
                            "Anomaly" if m_info.get("is_anomaly") else "Normal",
                        ),
                        confidence=float(m_info.get("confidence", m_info.get("anomaly_score", 0.0))),
                        anomaly_score=m_info.get("anomaly_score"),
                        latency_ms=float(m_info.get("latency_ms", 0.0)),
                        probabilities_json=m_info,
                    )
                )

        intrusion_log = models.IntrusionLog(
            flow_id=flow_record.id,
            source_ip=source_ip,
            destination_ip=destination_ip,
            protocol=protocol,
            destination_port=destination_port,
            detection_category=ai_out["detection_category"],
            prediction=ai_out["prediction"],
            attack_category=ai_out["attack_category"],
            confidence=ai_out["confidence"],
            uncertainty=ai_out.get("uncertainty", 0.0),
            anomaly_score=ai_out["anomaly_score"],
            isolation_forest_score=ai_out["isolation_forest_score"],
            risk_score=ai_out["risk_score"],
            severity=ai_out["severity"],
            recommended_action=ai_out["recommended_action"],
            is_synthetic_sample=is_synthetic_sample,
            explanation_json=ai_out["explanation"],
            model_breakdown_json=model_breakdown,
            mitre_mappings_json=ai_out["mitre_mappings"],
        )
        db.add(intrusion_log)
        db.commit()
        db.refresh(intrusion_log)

        alert = create_alert_if_needed(db, intrusion_log)

        return {
            "id": intrusion_log.id,
            "flow_id": flow_record.id,
            "source_ip": source_ip,
            "destination_ip": destination_ip,
            "protocol": protocol,
            "destination_port": destination_port,
            "detection_category": ai_out["detection_category"],
            "prediction": ai_out["prediction"],
            "attack_category": ai_out["attack_category"],
            "confidence": ai_out["confidence"],
            "uncertainty": ai_out.get("uncertainty", 0.0),
            "anomaly_score": ai_out["anomaly_score"],
            "isolation_forest_score": ai_out["isolation_forest_score"],
            "risk_score": ai_out["risk_score"],
            "severity": ai_out["severity"],
            "recommended_action": ai_out["recommended_action"],
            "is_synthetic_sample": is_synthetic_sample,
            "explanation": ai_out["explanation"],
            "model_breakdown": model_breakdown,
            "mitre_mappings": ai_out["mitre_mappings"],
            "detected_at": intrusion_log.detected_at.isoformat() if intrusion_log.detected_at else None,
            "alert": alert_to_dict(alert) if alert else None,
        }


detection_service = HybridDetectionService()
