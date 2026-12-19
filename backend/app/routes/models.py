"""AI Model status, real performance metrics, threshold calibration, and retraining routes."""

from __future__ import annotations

from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from ai_engine.evaluation.cross_dataset import check_dataset_availability
from backend.app.config import get_settings
from backend.app.database import models, repositories, schemas
from backend.app.database.connection import get_db
from backend.app.dependencies import require_analyst_or_admin, require_any_authenticated, require_super_admin
from backend.app.services.detection_service import drift_monitor
from backend.app.services.model_manager import model_manager

router = APIRouter(prefix="/api/models", tags=["AI Models"])


@router.get("")
def list_models(_user: models.User = Depends(require_any_authenticated)) -> Dict[str, Any]:
    return {
        "models": model_manager.get_model_statuses(),
        "retrain_status": model_manager.retrain_status,
    }


@router.get("/metrics")
def get_model_metrics(
    _user: models.User = Depends(require_any_authenticated),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    model_manager.sync_metrics_to_db(db)
    statuses = model_manager.get_model_statuses(db=db)
    report = model_manager.evaluation_report or {}
    settings = get_settings()
    return {
        "models": statuses,
        "versions": model_manager.list_versions(db),
        "dataset": report.get("dataset"),
        "splits": report.get("splits"),
        "preprocessing": report.get("preprocessing"),
        "global_shap_importance": report.get("global_shap_importance", []),
        "cross_day_evaluation": report.get("cross_day_evaluation"),
        "cross_dataset_evaluation": report.get("cross_dataset_evaluation"),
        "dataset_availability": check_dataset_availability(settings.MODEL_DIR + "/.."),
        "drift_status": drift_monitor.status(),
    }


@router.get("/versions")
def list_model_versions(
    model_name: Optional[str] = Query(default=None),
    _user: models.User = Depends(require_any_authenticated),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    return {"items": model_manager.list_versions(db, model_name=model_name)}


@router.post("/{model_name}/approve/{version_id}")
def approve_model_version(
    model_name: str,
    version_id: int,
    admin: models.User = Depends(require_super_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    try:
        res = model_manager.approve_version(db, model_name=model_name, version_id=version_id)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    repositories.log_audit_event(
        db,
        action="MODEL_VERSION_APPROVE",
        target_resource=f"{model_name}:{res['version_tag']}",
        outcome="SUCCESS",
        actor_user_id=admin.id,
        actor_username=admin.username,
    )
    return res


@router.post("/{model_name}/rollback")
def rollback_model_version(
    model_name: str,
    target_version_id: Optional[int] = Query(default=None),
    admin: models.User = Depends(require_super_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    try:
        res = model_manager.rollback_version(db, model_name=model_name, target_version_id=target_version_id)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    repositories.log_audit_event(
        db,
        action="MODEL_VERSION_ROLLBACK",
        target_resource=f"{model_name}:{res['version_tag']}",
        outcome="SUCCESS",
        actor_user_id=admin.id,
        actor_username=admin.username,
    )
    return res


@router.get("/experiments")
def list_experiments(_user: models.User = Depends(require_any_authenticated)) -> Dict[str, Any]:
    model_manager.load_all()
    report = model_manager.evaluation_report or {}
    return {
        "dataset": report.get("dataset"),
        "splits": report.get("splits"),
        "models": model_manager.get_model_statuses(),
        "cross_day_evaluation": report.get("cross_day_evaluation"),
        "cross_dataset_evaluation": report.get("cross_dataset_evaluation"),
    }


@router.post("/train")
def train_models_endpoint(
    payload: schemas.ModelRetrainRequest,
    admin: models.User = Depends(require_super_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    return retrain_models(payload, admin, db)


@router.post("/retrain")
def retrain_models(
    payload: schemas.ModelRetrainRequest,
    admin: models.User = Depends(require_super_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    try:
        res = model_manager.trigger_retrain(
            dataset_name=payload.dataset_name,
            max_rows=payload.max_rows,
            epochs=payload.epochs,
        )
    except RuntimeError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc

    repositories.log_system_event(
        db,
        "INFO",
        "MODELS",
        f"Admin {admin.username} initiated model retraining ({payload.model_name} on {payload.dataset_name})",
        actor_user_id=admin.id,
    )
    return res


@router.get("/retrain/status")
def get_retrain_status(_user: models.User = Depends(require_any_authenticated)) -> Dict[str, Any]:
    return model_manager.retrain_status


@router.get("/drift")
def get_drift_status(_user: models.User = Depends(require_any_authenticated)) -> Dict[str, Any]:
    return drift_monitor.status()


@router.post("/drift/{event_id}/transition")
def transition_drift_event(
    event_id: int,
    target_stage: str = Query(...),
    notes: str = Query(default=""),
    user: models.User = Depends(require_analyst_or_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    try:
        ev = drift_monitor.transition_drift_response(
            event_id=event_id,
            target_stage=target_stage,
            actor_username=user.username,
            notes=notes,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    repositories.log_audit_event(
        db,
        action="DRIFT_RESPONSE_TRANSITION",
        target_resource=f"drift_event:{event_id}",
        actor_user_id=user.id,
        actor_username=user.username,
        details={"stage": ev["response_stage"], "notes": notes},
    )
    return ev


@router.patch("/autoencoder/threshold")
def set_autoencoder_threshold(
    payload: schemas.AutoencoderThresholdUpdate,
    admin: models.User = Depends(require_super_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    try:
        res = model_manager.update_autoencoder_threshold(payload.threshold)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    repositories.log_system_event(
        db,
        "INFO",
        "MODELS",
        f"Autoencoder anomaly threshold updated to {payload.threshold}",
        actor_user_id=admin.id,
    )
    return res
