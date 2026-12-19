"""Unknown Threat Discovery Engine routes: novelty scoring, clustering, evidence, and analyst feedback."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import desc
from sqlalchemy.orm import Session

from ai_engine.unknown_threat_discovery import cluster_suspicious_flows, compute_novelty_score
from backend.app.database import models, repositories
from backend.app.database.connection import get_db
from backend.app.dependencies import require_analyst_or_admin, require_any_authenticated

router = APIRouter(prefix="/api/unknown-threats", tags=["Unknown Threat Discovery"])


class AnalystFeedbackRequest(BaseModel):
    cluster_id: Optional[int] = None
    intrusion_log_id: Optional[int] = None
    label: str = Field(
        pattern=r"^(CONFIRMED_SUSPICIOUS|BENIGN_BEHAVIOUR|KNOWN_ATTACK|FALSE_POSITIVE|REQUIRES_INVESTIGATION)$"
    )
    notes: Optional[str] = Field(default=None, max_length=2000)


def _serialize_cluster(c: models.ThreatDiscoveryCluster) -> Dict[str, Any]:
    return {
        "id": c.id,
        "cluster_code": c.cluster_code,
        "algorithm": c.algorithm,
        "first_observed_at": c.first_observed_at.isoformat() if c.first_observed_at else None,
        "last_observed_at": c.last_observed_at.isoformat() if c.last_observed_at else None,
        "flow_count": c.flow_count,
        "unique_source_ips": c.unique_source_ips_json or [],
        "unique_destination_ips": c.unique_destination_ips_json or [],
        "common_protocols": c.common_protocols_json or {},
        "novelty_score": c.novelty_score,
        "anomaly_evidence": c.anomaly_evidence_json or {},
        "related_alerts": c.related_alerts_json or [],
        "flow_ids": c.flow_ids_json or [],
        "visualization": c.visualization_json or [],
        "investigation_status": c.investigation_status,
        "created_at": c.created_at.isoformat() if c.created_at else None,
    }


@router.get("/overview")
def discovery_overview(
    _user: models.User = Depends(require_any_authenticated),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    clusters = (
        db.query(models.ThreatDiscoveryCluster)
        .order_by(desc(models.ThreatDiscoveryCluster.novelty_score), desc(models.ThreatDiscoveryCluster.id))
        .limit(50)
        .all()
    )
    suspicious_logs = (
        db.query(models.IntrusionLog)
        .filter(
            models.IntrusionLog.detection_category.in_(["SUSPICIOUS_UNKNOWN", "REQUIRES_INVESTIGATION"])
            | (models.IntrusionLog.anomaly_score >= 0.5)
        )
        .order_by(desc(models.IntrusionLog.detected_at))
        .limit(100)
        .all()
    )
    feedback_rows = (
        db.query(models.AnalystDiscoveryFeedback)
        .order_by(desc(models.AnalystDiscoveryFeedback.created_at))
        .limit(50)
        .all()
    )

    # Compute novelty distribution buckets [0-25, 25-50, 50-75, 75-100]
    hist = [
        {"name": "0–25", "value": 0},
        {"name": "25–50", "value": 0},
        {"name": "50–75", "value": 0},
        {"name": "75–100", "value": 0},
    ]
    for r in suspicious_logs:
        nov = compute_novelty_score(
            ae_score=r.anomaly_score,
            iforest_score=r.isolation_forest_score,
            supervised_uncertainty=r.uncertainty,
        )["novelty_score"]
        if nov < 25:
            hist[0]["value"] += 1
        elif nov < 50:
            hist[1]["value"] += 1
        elif nov < 75:
            hist[2]["value"] += 1
        else:
            hist[3]["value"] += 1

    return {
        "total_clusters": len(clusters),
        "new_patterns_count": sum(1 for c in clusters if c.investigation_status == "NEW"),
        "novelty_distribution": hist,
        "clusters": [_serialize_cluster(c) for c in clusters],
        "recent_feedback": [
            {
                "id": f.id,
                "cluster_id": f.cluster_id,
                "intrusion_log_id": f.intrusion_log_id,
                "analyst_username": f.analyst_username,
                "label": f.label,
                "notes": f.notes,
                "created_at": f.created_at.isoformat() if f.created_at else None,
            }
            for f in feedback_rows
        ],
    }


@router.post("/discover")
def run_discovery_clustering(
    eps: float = Query(default=0.85, ge=0.1, le=10.0),
    min_samples: int = Query(default=2, ge=1, le=50),
    user: models.User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    logs = (
        db.query(models.IntrusionLog)
        .filter(
            models.IntrusionLog.detection_category.in_(["SUSPICIOUS_UNKNOWN", "REQUIRES_INVESTIGATION"])
            | ((models.IntrusionLog.anomaly_score >= 0.50) & (models.IntrusionLog.prediction != "Benign"))
        )
        .order_by(desc(models.IntrusionLog.detected_at))
        .limit(500)
        .all()
    )
    flow_dicts: List[Dict[str, Any]] = []
    for r in logs:
        nov = compute_novelty_score(
            ae_score=r.anomaly_score,
            iforest_score=r.isolation_forest_score,
            supervised_uncertainty=r.uncertainty,
        )["novelty_score"]
        alert_ids = [a.id for a in r.alerts] if r.alerts else []
        flow_dicts.append(
            {
                "id": r.id,
                "source_ip": r.source_ip,
                "destination_ip": r.destination_ip,
                "destination_port": r.destination_port,
                "protocol": r.protocol,
                "detection_category": r.detection_category,
                "anomaly_score": r.anomaly_score,
                "isolation_forest_score": r.isolation_forest_score,
                "uncertainty": r.uncertainty,
                "risk_score": r.risk_score,
                "novelty_score": nov,
                "duration_us": r.flow.duration_us if r.flow else 0.0,
                "packet_count": r.flow.packet_count if r.flow else 1,
                "total_bytes": r.flow.total_bytes if r.flow else 0,
                "detected_at": r.detected_at.isoformat() if r.detected_at else None,
                "alert_id": alert_ids[0] if alert_ids else None,
            }
        )

    clustered = cluster_suspicious_flows(flow_dicts, eps=eps, min_samples=min_samples)
    saved: List[Dict[str, Any]] = []
    for c in clustered["clusters"]:
        first_dt = datetime.fromisoformat(c["first_observed_at"]) if c.get("first_observed_at") else None
        last_dt = datetime.fromisoformat(c["last_observed_at"]) if c.get("last_observed_at") else None
        rec = models.ThreatDiscoveryCluster(
            cluster_code=c["cluster_code"],
            algorithm=c["algorithm"],
            first_observed_at=first_dt,
            last_observed_at=last_dt,
            flow_count=c["flow_count"],
            unique_source_ips_json=c["unique_source_ips"],
            unique_destination_ips_json=c["unique_destination_ips"],
            common_protocols_json=c["common_protocols"],
            novelty_score=c["novelty_score"],
            anomaly_evidence_json=c["anomaly_evidence"],
            related_alerts_json=c["related_alerts"],
            flow_ids_json=c["flow_ids"],
            visualization_json=c["visualization"],
            investigation_status="NEW",
        )
        db.add(rec)
        db.flush()
        saved.append(_serialize_cluster(rec))
    db.commit()

    repositories.log_audit_event(
        db,
        action="UNKNOWN_THREAT_DISCOVERY",
        target_resource=f"{len(saved)}_clusters",
        outcome="SUCCESS",
        actor_user_id=user.id,
        actor_username=user.username,
    )
    return {
        "discovered_count": len(saved),
        "noise_count": clustered["noise_count"],
        "algorithm": clustered["algorithm"],
        "clusters": saved,
    }


@router.get("/clusters/{cluster_id}")
def get_cluster_detail(
    cluster_id: int,
    _user: models.User = Depends(require_any_authenticated),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    rec = db.query(models.ThreatDiscoveryCluster).filter(models.ThreatDiscoveryCluster.id == cluster_id).first()
    if rec is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Cluster not found.")

    flow_ids = rec.flow_ids_json or []
    flows = (
        db.query(models.IntrusionLog).filter(models.IntrusionLog.id.in_(flow_ids)).all()
        if flow_ids
        else []
    )
    feedback = (
        db.query(models.AnalystDiscoveryFeedback)
        .filter(models.AnalystDiscoveryFeedback.cluster_id == rec.id)
        .order_by(desc(models.AnalystDiscoveryFeedback.created_at))
        .all()
    )
    incidents = (
        db.query(models.Incident)
        .filter(models.Incident.primary_source_ip.in_(rec.unique_source_ips_json or []))
        .order_by(desc(models.Incident.updated_at))
        .limit(10)
        .all()
    )
    return {
        **_serialize_cluster(rec),
        "flows": [
            {
                "id": f.id,
                "source_ip": f.source_ip,
                "destination_ip": f.destination_ip,
                "destination_port": f.destination_port,
                "protocol": f.protocol,
                "detection_category": f.detection_category,
                "anomaly_score": f.anomaly_score,
                "isolation_forest_score": f.isolation_forest_score,
                "uncertainty": f.uncertainty,
                "risk_score": f.risk_score,
                "severity": f.severity,
                "detected_at": f.detected_at.isoformat() if f.detected_at else None,
            }
            for f in flows
        ],
        "related_incidents": [
            {
                "id": inc.id,
                "incident_code": inc.incident_code,
                "title": inc.title,
                "severity": inc.severity,
                "status": inc.status,
            }
            for inc in incidents
        ],
        "feedback": [
            {
                "id": fb.id,
                "analyst_username": fb.analyst_username,
                "label": fb.label,
                "notes": fb.notes,
                "created_at": fb.created_at.isoformat() if fb.created_at else None,
            }
            for fb in feedback
        ],
    }


@router.post("/feedback", status_code=status.HTTP_201_CREATED)
def submit_analyst_feedback(
    payload: AnalystFeedbackRequest,
    user: models.User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    if payload.cluster_id is None and payload.intrusion_log_id is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Either cluster_id or intrusion_log_id must be provided.",
        )

    if payload.cluster_id is not None:
        cluster = (
            db.query(models.ThreatDiscoveryCluster)
            .filter(models.ThreatDiscoveryCluster.id == payload.cluster_id)
            .first()
        )
        if cluster is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Cluster not found.")
        cluster.investigation_status = (
            "INVESTIGATING" if payload.label == "REQUIRES_INVESTIGATION" else "RESOLVED"
        )

    fb = models.AnalystDiscoveryFeedback(
        cluster_id=payload.cluster_id,
        intrusion_log_id=payload.intrusion_log_id,
        analyst_id=user.id,
        analyst_username=user.username,
        label=payload.label,
        notes=payload.notes,
    )
    db.add(fb)
    db.commit()
    db.refresh(fb)

    repositories.log_audit_event(
        db,
        action="UNKNOWN_THREAT_FEEDBACK",
        target_resource=f"cluster:{payload.cluster_id}" if payload.cluster_id else f"log:{payload.intrusion_log_id}",
        outcome="SUCCESS",
        actor_user_id=user.id,
        actor_username=user.username,
        details={"label": payload.label},
    )
    return {
        "id": fb.id,
        "cluster_id": fb.cluster_id,
        "intrusion_log_id": fb.intrusion_log_id,
        "analyst_username": fb.analyst_username,
        "label": fb.label,
        "notes": fb.notes,
        "created_at": fb.created_at.isoformat() if fb.created_at else None,
    }
