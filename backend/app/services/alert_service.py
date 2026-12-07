"""Alert generation and incident correlation service."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional

from sqlalchemy.orm import Session

from backend.app.database import models


def create_alert_if_needed(
    db: Session,
    intrusion_log: models.IntrusionLog,
) -> Optional[models.Alert]:
    """Create an Alert and correlate into an Incident when risk/severity warrants SOC attention."""
    if intrusion_log.prediction == "Benign" and intrusion_log.risk_score < 40:
        return None

    # Correlate with recent open incident from same source IP within last 24h
    cutoff = datetime.now(timezone.utc) - timedelta(hours=24)
    incident = (
        db.query(models.Incident)
        .filter(
            models.Incident.primary_source_ip == intrusion_log.source_ip,
            models.Incident.status != "CLOSED",
            models.Incident.created_at >= cutoff,
        )
        .order_by(models.Incident.id.desc())
        .first()
    )

    if incident is None:
        code = f"INC-{datetime.now(timezone.utc).strftime('%Y%m%d')}-{intrusion_log.id:05d}"
        incident = models.Incident(
            incident_code=code,
            title=f"{intrusion_log.attack_category} activity from {intrusion_log.source_ip}",
            summary=(
                f"Detected {intrusion_log.prediction.lower()} {intrusion_log.attack_category} flow "
                f"targeting {intrusion_log.destination_ip}:{intrusion_log.destination_port} "
                f"(risk={intrusion_log.risk_score}, severity={intrusion_log.severity})."
            ),
            severity=intrusion_log.severity,
            status="OPEN",
            primary_source_ip=intrusion_log.source_ip,
            affected_assets_json=[intrusion_log.destination_ip],
            alert_count=1,
            max_risk_score=intrusion_log.risk_score,
        )
        db.add(incident)
        db.flush()
    else:
        incident.alert_count += 1
        incident.max_risk_score = max(incident.max_risk_score, intrusion_log.risk_score)
        assets = list(incident.affected_assets_json or [])
        if intrusion_log.destination_ip not in assets:
            assets.append(intrusion_log.destination_ip)
            incident.affected_assets_json = assets
        severity_rank = {"INFORMATIONAL": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
        if severity_rank.get(intrusion_log.severity, 0) > severity_rank.get(incident.severity, 0):
            incident.severity = intrusion_log.severity

    alert = models.Alert(
        intrusion_log_id=intrusion_log.id,
        incident_id=incident.id,
        title=f"[{intrusion_log.severity}] {intrusion_log.attack_category} detected",
        description=(
            f"Source {intrusion_log.source_ip} -> {intrusion_log.destination_ip}:{intrusion_log.destination_port} "
            f"({intrusion_log.protocol}) | Risk {intrusion_log.risk_score}/100 | "
            f"Confidence {intrusion_log.confidence:.2f} | Anomaly {intrusion_log.anomaly_score:.2f}"
        ),
        severity=intrusion_log.severity,
        status="OPEN",
        source_ip=intrusion_log.source_ip,
        destination_ip=intrusion_log.destination_ip,
        attack_category=intrusion_log.attack_category,
        risk_score=intrusion_log.risk_score,
        is_synthetic_sample=intrusion_log.is_synthetic_sample,
    )
    db.add(alert)
    db.commit()
    db.refresh(alert)
    return alert


def alert_to_dict(alert: models.Alert) -> Dict[str, Any]:
    return {
        "id": alert.id,
        "intrusion_log_id": alert.intrusion_log_id,
        "incident_id": alert.incident_id,
        "title": alert.title,
        "description": alert.description,
        "severity": alert.severity,
        "status": alert.status,
        "source_ip": alert.source_ip,
        "destination_ip": alert.destination_ip,
        "attack_category": alert.attack_category,
        "risk_score": alert.risk_score,
        "is_synthetic_sample": alert.is_synthetic_sample,
        "resolution_notes": alert.resolution_notes,
        "created_at": alert.created_at.isoformat() if alert.created_at else None,
        "resolved_at": alert.resolved_at.isoformat() if alert.resolved_at else None,
    }
