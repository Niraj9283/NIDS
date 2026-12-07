"""AI Model status, real performance metrics, threshold calibration, and retraining routes."""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from backend.app.database import models, repositories, schemas
from backend.app.database.connection import get_db
from backend.app.dependencies import require_admin, require_any_authenticated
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
    statuses = model_manager.get_model_statuses()
    report = model_manager.evaluation_report or {}
    return {
        "models": statuses,
        "dataset": report.get("dataset"),
        "splits": report.get("splits"),
        "preprocessing": report.get("preprocessing"),
        "global_shap_importance": report.get("global_shap_importance", []),
        "cross_day_evaluation": report.get("cross_day_evaluation"),
        "cross_dataset_evaluation": report.get("cross_dataset_evaluation"),
    }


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
    admin: models.User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    return retrain_models(payload, admin, db)


@router.post("/retrain")
def retrain_models(
    payload: schemas.ModelRetrainRequest,
    admin: models.User = Depends(require_admin),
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


@router.patch("/autoencoder/threshold")
def set_autoencoder_threshold(
    payload: schemas.AutoencoderThresholdUpdate,
    admin: models.User = Depends(require_admin),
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
