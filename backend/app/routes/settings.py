"""System configuration, IPS mode, detection weights, and audit logs routes."""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import desc
from sqlalchemy.orm import Session

from backend.app.config import get_settings
from backend.app.database import models, repositories, schemas
from backend.app.database.connection import get_db
from backend.app.dependencies import require_admin, require_any_authenticated
from backend.app.routes.prevention import ip_blocker_service
from backend.app.services.model_manager import model_manager
from backend.app.services.threat_intelligence import threat_intel_service
from prevention.ip_blocker import IPSMode

router = APIRouter(prefix="/api/settings", tags=["Settings"])


@router.get("")
def get_system_settings(
    _user: models.User = Depends(require_any_authenticated),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    settings = get_settings()
    model_manager.load_all()
    logs = db.query(models.SystemLog).order_by(desc(models.SystemLog.created_at)).limit(30).all()
    return {
        "app_name": settings.APP_NAME,
        "environment": settings.APP_ENV,
        "enable_gpu": settings.ENABLE_GPU,
        "ips_mode": ip_blocker_service.mode.value,
        "firewall_adapter": ip_blocker_service.adapter.adapter_name,
        "protected_ips": sorted(ip_blocker_service.protected_ips),
        "allow_sample_mode": settings.ALLOW_SAMPLE_MODE,
        "detection_weights": {
            "xgboost": settings.DETECTION_WEIGHT_XGBOOST,
            "ft_transformer": settings.DETECTION_WEIGHT_FT_TRANSFORMER,
            "lstm": settings.DETECTION_WEIGHT_LSTM,
            "autoencoder": settings.DETECTION_WEIGHT_AUTOENCODER,
        },
        "autoencoder_threshold": model_manager.autoencoder.threshold_ if model_manager.autoencoder else None,
        "threat_intelligence": threat_intel_service.get_provider_status(),
        "recent_system_logs": [
            {
                "id": l.id,
                "level": l.level,
                "category": l.category,
                "message": l.message,
                "created_at": l.created_at.isoformat() if l.created_at else None,
            }
            for l in logs
        ],
    }


@router.patch("")
def update_system_settings(
    payload: schemas.SettingsUpdateRequest,
    admin: models.User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    settings = get_settings()
    if payload.ips_mode is not None:
        ip_blocker_service.mode = IPSMode(payload.ips_mode)
    if payload.weight_xgboost is not None:
        settings.DETECTION_WEIGHT_XGBOOST = payload.weight_xgboost
    if payload.weight_ft_transformer is not None:
        settings.DETECTION_WEIGHT_FT_TRANSFORMER = payload.weight_ft_transformer
    if payload.weight_lstm is not None:
        settings.DETECTION_WEIGHT_LSTM = payload.weight_lstm
    if payload.weight_autoencoder is not None:
        settings.DETECTION_WEIGHT_AUTOENCODER = payload.weight_autoencoder
    if payload.autoencoder_threshold is not None:
        try:
            model_manager.update_autoencoder_threshold(payload.autoencoder_threshold)
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    repositories.log_system_event(
        db,
        "INFO",
        "SETTINGS",
        f"Admin {admin.username} updated system settings (ips_mode={ip_blocker_service.mode.value})",
        actor_user_id=admin.id,
    )
    return get_system_settings(admin, db)
