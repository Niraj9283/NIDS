"""Attack Campaign Correlation and Temporal Network Topology API routes."""

from __future__ import annotations

from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from backend.app.database import models
from backend.app.database.connection import get_db
from backend.app.dependencies import require_any_authenticated
from backend.app.services.correlation_service import (
    build_temporal_network_graph,
    correlate_attack_campaigns,
)

router = APIRouter(prefix="/api/campaigns", tags=["Attack Campaigns & Topology"])


@router.get("")
def list_attack_campaigns(
    window_minutes: int = Query(default=120, ge=1, le=10080),
    _user: models.User = Depends(require_any_authenticated),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    return correlate_attack_campaigns(db, window_minutes=window_minutes)


@router.get("/topology")
def get_network_topology(
    window_minutes: int = Query(default=120, ge=1, le=10080),
    incident_id: Optional[int] = Query(default=None),
    _user: models.User = Depends(require_any_authenticated),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    return build_temporal_network_graph(db, window_minutes=window_minutes, incident_id=incident_id)
