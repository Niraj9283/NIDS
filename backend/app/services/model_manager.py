"""Model lifecycle, artifact loading, metrics syncing, and retraining manager."""

from __future__ import annotations

import hashlib
import json
import logging
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from ai_engine.explainability.shap_explainer import ShapFeatureExplainer
from ai_engine.models.autoencoder.model import AutoencoderAnomalyModel
from ai_engine.models.ft_transformer.model import FTTransformerIDSModel
from ai_engine.models.isolation_forest.model import IsolationForestAnomalyModel
from ai_engine.models.lstm.model import LSTMIDSModel
from ai_engine.models.xgboost.model import XGBoostIDSModel
from ai_engine.preprocessing.pipeline import SentinelXPreprocessingPipeline
from backend.app.config import get_settings
from backend.app.database import models as db_models

logger = logging.getLogger(__name__)


class ModelManager:
    """Thread-safe singleton managing trained AI artifacts and real evaluation metrics."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self.pipeline: Optional[SentinelXPreprocessingPipeline] = None
        self.xgboost: Optional[XGBoostIDSModel] = None
        self.ft_transformer: Optional[FTTransformerIDSModel] = None
        self.lstm: Optional[LSTMIDSModel] = None
        self.autoencoder: Optional[AutoencoderAnomalyModel] = None
        self.isolation_forest: Optional[IsolationForestAnomalyModel] = None
        self.shap_explainer: Optional[ShapFeatureExplainer] = None
        self.evaluation_report: Optional[Dict[str, Any]] = None
        self.dataset_profile: Optional[Dict[str, Any]] = None
        self.retrain_status: Dict[str, Any] = {"status": "IDLE", "last_run": None, "error": None, "progress_pct": 0, "logs": []}
        self._loaded = False

    def load_all(self, force: bool = False) -> Dict[str, bool]:
        with self._lock:
            if self._loaded and not force:
                return self.availability()

            settings = get_settings()
            model_dir = Path(settings.MODEL_DIR)
            use_gpu = settings.ENABLE_GPU

            pipe_path = model_dir / "preprocessing_pipeline.joblib"
            if pipe_path.exists():
                try:
                    self.pipeline = SentinelXPreprocessingPipeline.load(pipe_path)
                except Exception as exc:
                    logger.error("Failed loading preprocessing pipeline: %s", exc)
                    self.pipeline = None
            else:
                self.pipeline = None

            xgb_dir = model_dir / "xgboost"
            if (xgb_dir / "xgboost_model.joblib").exists():
                try:
                    self.xgboost = XGBoostIDSModel.load(xgb_dir)
                    feat_names = (
                        self.pipeline.selected_feature_names_
                        if self.pipeline
                        else self.xgboost.feature_names_
                    )
                    self.shap_explainer = ShapFeatureExplainer(self.xgboost, feat_names)
                except Exception as exc:
                    logger.error("Failed loading XGBoost model: %s", exc)
                    self.xgboost = None
                    self.shap_explainer = None
            else:
                self.xgboost = None
                self.shap_explainer = None

            ft_dir = model_dir / "ft_transformer"
            if (ft_dir / "ft_transformer.pt").exists():
                try:
                    self.ft_transformer = FTTransformerIDSModel.load(ft_dir, use_gpu=use_gpu)
                except Exception as exc:
                    logger.error("Failed loading FT-Transformer model: %s", exc)
                    self.ft_transformer = None
            else:
                self.ft_transformer = None

            lstm_dir = model_dir / "lstm"
            if (lstm_dir / "lstm_model.pt").exists():
                try:
                    self.lstm = LSTMIDSModel.load(lstm_dir, use_gpu=use_gpu)
                except Exception as exc:
                    logger.error("Failed loading LSTM model: %s", exc)
                    self.lstm = None
            else:
                self.lstm = None

            ae_dir = model_dir / "autoencoder"
            if (ae_dir / "autoencoder.pt").exists():
                try:
                    self.autoencoder = AutoencoderAnomalyModel.load(ae_dir, use_gpu=use_gpu)
                except Exception as exc:
                    logger.error("Failed loading Autoencoder model: %s", exc)
                    self.autoencoder = None
            else:
                self.autoencoder = None

            if_dir = model_dir / "isolation_forest"
            if (if_dir / "isolation_forest.joblib").exists():
                try:
                    self.isolation_forest = IsolationForestAnomalyModel.load(if_dir)
                except Exception as exc:
                    logger.error("Failed loading Isolation Forest model: %s", exc)
                    self.isolation_forest = None
            else:
                self.isolation_forest = None

            eval_path = model_dir / "evaluation_report.json"
            if eval_path.exists():
                try:
                    self.evaluation_report = json.loads(eval_path.read_text(encoding="utf-8"))
                except Exception as exc:
                    logger.error("Failed loading evaluation_report.json: %s", exc)
                    self.evaluation_report = None
            else:
                self.evaluation_report = None

            prof_path = model_dir / "dataset_profile.json"
            if prof_path.exists():
                try:
                    self.dataset_profile = json.loads(prof_path.read_text(encoding="utf-8"))
                except Exception:
                    self.dataset_profile = None

            self._loaded = True
            return self.availability()

    def availability(self) -> Dict[str, bool]:
        return {
            "pipeline": self.pipeline is not None,
            "xgboost": self.xgboost is not None,
            "ft_transformer": self.ft_transformer is not None,
            "lstm": self.lstm is not None,
            "autoencoder": self.autoencoder is not None,
            "isolation_forest": self.isolation_forest is not None,
        }

    def any_supervised_ready(self) -> bool:
        self.load_all()
        return self.pipeline is not None and any(
            m is not None for m in (self.xgboost, self.ft_transformer, self.lstm)
        )

    def sync_metrics_to_db(self, db: Session) -> None:
        """Persist verified evaluation_report.json metrics into ModelVersion and ModelMetric tables."""
        self.load_all()
        if not self.evaluation_report:
            return
        dataset_name = self.evaluation_report.get("dataset", "CIC-IDS2017")
        train_samples = int(self.evaluation_report.get("splits", {}).get("train_rows", 0))
        models_eval = self.evaluation_report.get("models", {})
        settings = get_settings()

        for model_name, payload in models_eval.items():
            metrics = payload.get("metrics", {})
            cm = payload.get("confusion_matrix", {})
            latency = payload.get("inference_latency", {})
            existing_ver = (
                db.query(db_models.ModelVersion)
                .filter(
                    db_models.ModelVersion.model_name == model_name,
                    db_models.ModelVersion.dataset_name == dataset_name,
                )
                .order_by(db_models.ModelVersion.id.desc())
                .first()
            )
            if existing_ver is None:
                ver = db_models.ModelVersion(
                    model_name=model_name,
                    version_tag="v1.0.0",
                    artifact_path=str(Path(settings.MODEL_DIR) / model_name),
                    is_active=True,
                    status="TRAINED",
                    dataset_name=dataset_name,
                    training_samples=train_samples,
                )
                db.add(ver)
                db.flush()
            else:
                ver = existing_ver

            existing_metric = (
                db.query(db_models.ModelMetric)
                .filter(db_models.ModelMetric.model_version_id == ver.id)
                .first()
            )
            if existing_metric is None:
                db.add(
                    db_models.ModelMetric(
                        model_version_id=ver.id,
                        model_name=model_name,
                        dataset_name=dataset_name,
                        accuracy=float(metrics.get("accuracy", 0.0)),
                        precision=float(metrics.get("precision", 0.0)),
                        recall=float(metrics.get("recall", 0.0)),
                        f1_score=float(metrics.get("f1_score", 0.0)),
                        false_positive_rate=float(metrics.get("false_positive_rate", 0.0)),
                        false_negative_rate=float(metrics.get("false_negative_rate", 0.0)),
                        roc_auc=metrics.get("roc_auc"),
                        pr_auc=metrics.get("pr_auc"),
                        inference_latency_ms=float(latency.get("ms_per_sample", 0.0)),
                        confusion_matrix_json=cm,
                        details_json=payload.get("details", {}),
                    )
                )
        db.commit()

    def get_model_statuses(self, db: Optional[Session] = None) -> List[Dict[str, Any]]:
        self.load_all()
        avail = self.availability()
        eval_models = (self.evaluation_report or {}).get("models", {})
        schema_ver = self.pipeline.metadata().get("schema_version", "cic_flow_v1") if self.pipeline else "cic_flow_v1"
        results: List[Dict[str, Any]] = []
        for name in ("xgboost", "ft_transformer", "lstm", "autoencoder", "isolation_forest"):
            is_trained = avail.get(name, False)
            eval_data = eval_models.get(name) if is_trained else None
            active_ver_tag = "v1.0.0"
            if db is not None:
                active_row = (
                    db.query(db_models.ModelVersion)
                    .filter(db_models.ModelVersion.model_name == name, db_models.ModelVersion.is_active == True)  # noqa: E712
                    .order_by(db_models.ModelVersion.id.desc())
                    .first()
                )
                if active_row is not None:
                    active_ver_tag = active_row.version_tag
            results.append(
                {
                    "model_name": name,
                    "active_version": active_ver_tag if is_trained else None,
                    "feature_schema_version": schema_ver if is_trained else None,
                    "status": "TRAINED" if is_trained else "NOT_TRAINED",
                    "message": None if is_trained else "Model not trained.",
                    "metrics": eval_data.get("metrics") if eval_data else None,
                    "confusion_matrix": eval_data.get("confusion_matrix") if eval_data else None,
                    "inference_latency": eval_data.get("inference_latency") if eval_data else None,
                    "details": eval_data.get("details") if eval_data else None,
                }
            )
        return results

    @staticmethod
    def _compute_artifact_hash(artifact_path: Optional[str]) -> str:
        if not artifact_path:
            return "N/A"
        p = Path(artifact_path)
        if not p.is_file():
            return "MISSING"
        h = hashlib.sha256()
        with p.open("rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()

    def list_versions(self, db: Session, model_name: Optional[str] = None) -> List[Dict[str, Any]]:
        self.sync_metrics_to_db(db)
        q = db.query(db_models.ModelVersion)
        if model_name:
            q = q.filter(db_models.ModelVersion.model_name == model_name)
        rows = q.order_by(db_models.ModelVersion.id.desc()).limit(100).all()
        return [
            {
                "id": r.id,
                "model_name": r.model_name,
                "architecture": r.model_name,
                "version_tag": r.version_tag,
                "dataset_name": r.dataset_name,
                "training_samples": r.training_samples,
                "feature_schema_version": "cic-77-v1",
                "status": r.status,
                "deployment_status": "ACTIVE" if r.is_active else r.status,
                "is_active": r.is_active,
                "artifact_path": r.artifact_path,
                "artifact_hash": self._compute_artifact_hash(r.artifact_path),
                "trained_at": r.trained_at.isoformat() if r.trained_at else None,
            }
            for r in rows
        ]

    def stage_candidate_version(
        self,
        db: Session,
        model_name: str,
        version_tag: str,
        dataset_name: str,
        training_samples: int = 0,
        artifact_path: Optional[str] = None,
    ) -> db_models.ModelVersion:
        """Register a newly trained candidate version without overwriting the active production model."""
        settings = get_settings()
        rec = db_models.ModelVersion(
            model_name=model_name,
            version_tag=version_tag,
            artifact_path=artifact_path or str(Path(settings.MODEL_DIR) / model_name),
            is_active=False,
            status="CANDIDATE",
            dataset_name=dataset_name,
            training_samples=training_samples,
        )
        db.add(rec)
        db.commit()
        db.refresh(rec)
        return rec

    def approve_version(self, db: Session, model_name: str, version_id: int) -> Dict[str, Any]:
        target = (
            db.query(db_models.ModelVersion)
            .filter(db_models.ModelVersion.id == version_id, db_models.ModelVersion.model_name == model_name)
            .first()
        )
        if target is None:
            raise ValueError(f"Model version {version_id} for '{model_name}' not found.")
        others = (
            db.query(db_models.ModelVersion)
            .filter(db_models.ModelVersion.model_name == model_name, db_models.ModelVersion.is_active == True)  # noqa: E712
            .all()
        )
        for o in others:
            o.is_active = False
            if o.status == "ACTIVE":
                o.status = "ARCHIVED"
        target.is_active = True
        target.status = "ACTIVE"
        db.commit()
        db.refresh(target)
        return {
            "id": target.id,
            "model_name": target.model_name,
            "version_tag": target.version_tag,
            "status": target.status,
            "is_active": target.is_active,
        }

    def rollback_version(self, db: Session, model_name: str, target_version_id: Optional[int] = None) -> Dict[str, Any]:
        if target_version_id is not None:
            target = (
                db.query(db_models.ModelVersion)
                .filter(db_models.ModelVersion.id == target_version_id, db_models.ModelVersion.model_name == model_name)
                .first()
            )
        else:
            target = (
                db.query(db_models.ModelVersion)
                .filter(
                    db_models.ModelVersion.model_name == model_name,
                    db_models.ModelVersion.is_active == False,  # noqa: E712
                    db_models.ModelVersion.status.in_(["ARCHIVED", "TRAINED", "ACTIVE"]),
                )
                .order_by(db_models.ModelVersion.id.desc())
                .first()
            )
        if target is None:
            raise ValueError(f"No previous version available for rollback of '{model_name}'.")
        return self.approve_version(db, model_name, target.id)

    def update_autoencoder_threshold(self, new_threshold: float) -> Dict[str, Any]:
        self.load_all()
        if self.autoencoder is None:
            raise ValueError("Autoencoder model is not trained.")
        self.autoencoder.set_threshold(new_threshold)
        settings = get_settings()
        self.autoencoder.save(Path(settings.MODEL_DIR) / "autoencoder")
        return {
            "model_name": "autoencoder",
            "threshold": self.autoencoder.threshold_,
            "calibration_info": self.autoencoder.calibration_info_,
        }

    def trigger_retrain(self, dataset_name: str = "CIC-IDS2017", max_rows: int = 100_000, epochs: int = 8) -> Dict[str, Any]:
        if self.retrain_status.get("status") == "RUNNING":
            raise RuntimeError("A retraining job is already running.")

        def _worker() -> None:
            from ai_engine.training.train_all import run_full_pipeline

            with self._lock:
                self.retrain_status = {
                    "status": "RUNNING",
                    "progress_pct": 10,
                    "started_at": datetime.now(timezone.utc).isoformat(),
                    "dataset": dataset_name,
                    "error": None,
                    "logs": [f"Started background retraining on {dataset_name} (max_rows={max_rows}, epochs={epochs})"],
                }
            try:
                settings = get_settings()
                project_root = Path(settings.MODEL_DIR).parent
                run_full_pipeline(
                    project_root=project_root,
                    dataset_name=dataset_name,
                    max_total_rows=max_rows,
                    epochs=epochs,
                    skip_profile=True,
                )
                self.load_all(force=True)
                self.retrain_status = {
                    "status": "COMPLETED",
                    "progress_pct": 100,
                    "completed_at": datetime.now(timezone.utc).isoformat(),
                    "dataset": dataset_name,
                    "error": None,
                    "logs": [
                        f"Started background retraining on {dataset_name}",
                        "Training & evaluation pipeline completed. Candidate models staged for admin approval.",
                    ],
                }
            except Exception as exc:
                logger.exception("Retraining failed: %s", exc)
                self.retrain_status = {
                    "status": "FAILED",
                    "progress_pct": 0,
                    "completed_at": datetime.now(timezone.utc).isoformat(),
                    "dataset": dataset_name,
                    "error": str(exc),
                    "logs": [f"Retraining failed: {exc}"],
                }

        thread = threading.Thread(target=_worker, daemon=True)
        thread.start()
        return {"status": "STARTED", "dataset": dataset_name, "max_rows": max_rows, "epochs": epochs}


model_manager = ModelManager()
