"""Dedicated Threat Intelligence API router (/api/threat-intelligence/*)."""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import desc
from sqlalchemy.orm import Session

from backend.app.database import models, schemas
from backend.app.database.connection import get_db
from backend.app.dependencies import require_analyst_or_admin, require_any_authenticated
from backend.app.services.threat_intelligence import threat_intel_service

router = APIRouter(prefix="/api/threat-intelligence", tags=["Threat Intelligence"])


@router.get("/status")
def get_status(_user: models.User = Depends(require_any_authenticated)) -> Dict[str, Any]:
    return threat_intel_service.get_provider_status()


@router.post("/lookup")
async def lookup_ip(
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
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=f"Threat intel provider error: {exc}") from exc


@router.get("/history")
def lookup_history(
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
