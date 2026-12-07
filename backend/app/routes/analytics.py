"""Threat Intelligence & Dataset Analytics routes."""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import desc
from sqlalchemy.orm import Session

from backend.app.database import models, schemas
from backend.app.database.connection import get_db
from backend.app.dependencies import require_analyst_or_admin, require_any_authenticated
from backend.app.services.model_manager import model_manager
from backend.app.services.threat_intelligence import threat_intel_service

router = APIRouter(prefix="/api/analytics", tags=["Analytics & Threat Intelligence"])


@router.get("/threat-intel/status")
def threat_intel_status(_user: models.User = Depends(require_any_authenticated)) -> Dict[str, Any]:
    return threat_intel_service.get_provider_status()


@router.post("/threat-intel/lookup")
async def threat_intel_lookup(
    payload: schemas.ThreatIntelLookupRequest,
    user: models.User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    try:
        return await threat_intel_service.lookup_ip(db=db, ip_address=payload.ip_address, user_id=user.id)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"External threat intelligence provider error: {exc}",
        ) from exc


@router.get("/threat-intel/history")
def threat_intel_history(
    _user: models.User = Depends(require_any_authenticated),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    rows = (
        db.query(models.ThreatIntelligenceRecord)
        .order_by(desc(models.ThreatIntelligenceRecord.last_checked_at))
        .limit(50)
        .all()
    )
    return {
        "items": [
            {
                "id": r.id,
                "ip_address": r.ip_address,
                "provider": r.provider,
                "is_malicious": r.is_malicious,
                "reputation_score": r.reputation_score,
                "country": r.country,
                "isp": r.isp,
                "last_checked_at": r.last_checked_at.isoformat() if r.last_checked_at else None,
            }
            for r in rows
        ]
    }


@router.get("/datasets")
def dataset_profiles(_user: models.User = Depends(require_any_authenticated)) -> Dict[str, Any]:
    model_manager.load_all()
    return {
        "datasets": model_manager.dataset_profile or {},
        "cross_day_evaluation": (model_manager.evaluation_report or {}).get("cross_day_evaluation"),
        "cross_dataset_evaluation": (model_manager.evaluation_report or {}).get("cross_dataset_evaluation"),
    }


@router.get("/mitre")
def mitre_attack_overview(
    _user: models.User = Depends(require_any_authenticated),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    logs = (
        db.query(models.IntrusionLog)
        .filter(models.IntrusionLog.prediction != "Benign")
        .order_by(desc(models.IntrusionLog.detected_at))
        .limit(500)
        .all()
    )
    tactic_counts: Dict[str, int] = {}
    technique_counts: Dict[str, Dict[str, Any]] = {}
    events: list[Dict[str, Any]] = []

    for log in logs:
        mappings = log.mitre_mappings_json or []
        for m in mappings:
            tactic = m.get("tactic", "Unknown")
            tid = m.get("technique_id", "")
            tactic_counts[tactic] = tactic_counts.get(tactic, 0) + 1
            if tid not in technique_counts:
                technique_counts[tid] = {
                    "technique_id": tid,
                    "technique_name": m.get("technique_name", tid),
                    "tactic": tactic,
                    "count": 0,
                    "reference": m.get("reference", "https://attack.mitre.org/"),
                }
            technique_counts[tid]["count"] += 1
            if len(events) < 50:
                events.append(
                    {
                        "intrusion_log_id": log.id,
                        "source_ip": log.source_ip,
                        "destination_ip": log.destination_ip,
                        "severity": log.severity,
                        "detected_at": log.detected_at.isoformat() if log.detected_at else None,
                        **m,
                    }
                )

    return {
        "tactic_distribution": [{"name": k, "value": v} for k, v in sorted(tactic_counts.items(), key=lambda x: -x[1])],
        "techniques": sorted(technique_counts.values(), key=lambda x: -x["count"]),
        "recent_mappings": events,
    }
