"""Unknown Threat Discovery Engine: novelty scoring, suspicious-flow clustering, and LOFO holdout."""

from __future__ import annotations

import logging
import time
import uuid
from collections import Counter
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

import numpy as np
import pandas as pd
from sklearn.cluster import DBSCAN
from sklearn.decomposition import PCA
from sklearn.metrics import silhouette_score
from sklearn.preprocessing import RobustScaler

from ai_engine.evaluation.metrics import compute_binary_error_rates
from ai_engine.models.isolation_forest.model import IsolationForestAnomalyModel
from ai_engine.models.xgboost.model import XGBoostIDSModel
from ai_engine.preprocessing.encoding import map_attack_family
from ai_engine.preprocessing.pipeline import SentinelXPreprocessingPipeline

logger = logging.getLogger(__name__)

try:
    import hdbscan  # type: ignore

    HAS_HDBSCAN = True
except Exception:
    HAS_HDBSCAN = False


@dataclass
class NoveltyConfig:
    """Configurable weights for independent novelty scoring (0-100).

    Limitation: A high novelty score indicates statistical or behavioural deviation
    from learned baselines; it does NOT automatically confirm a zero-day cyberattack.
    """

    ae_weight: float = 0.25
    iforest_weight: float = 0.25
    uncertainty_weight: float = 0.20
    dist_weight: float = 0.15
    behaviour_weight: float = 0.15


def compute_novelty_score(
    ae_score: float,
    iforest_score: float,
    supervised_uncertainty: float,
    feature_dist_deviation: float = 0.0,
    behaviour_deviation: float = 0.0,
    config: Optional[NoveltyConfig] = None,
) -> Dict[str, Any]:
    """Normalize independent anomaly/uncertainty/deviation signals and compute novelty score [0, 100]."""
    cfg = config or NoveltyConfig()
    ae_n = float(np.clip(ae_score if np.isfinite(ae_score) else 0.0, 0.0, 1.0))
    if_n = float(np.clip(iforest_score if np.isfinite(iforest_score) else 0.0, 0.0, 1.0))
    unc_n = float(np.clip(supervised_uncertainty if np.isfinite(supervised_uncertainty) else 0.0, 0.0, 1.0))
    # Feature distribution deviation (z-score / L2 norm) mapped smoothly via 1 - exp(-x/3)
    dist_raw = max(0.0, float(feature_dist_deviation if np.isfinite(feature_dist_deviation) else 0.0))
    dist_n = float(1.0 - np.exp(-dist_raw / 3.0))
    beh_n = float(np.clip(behaviour_deviation if np.isfinite(behaviour_deviation) else 0.0, 0.0, 1.0))

    w_sum = (
        cfg.ae_weight
        + cfg.iforest_weight
        + cfg.uncertainty_weight
        + cfg.dist_weight
        + cfg.behaviour_weight
    ) or 1.0
    combined = (
        cfg.ae_weight * ae_n
        + cfg.iforest_weight * if_n
        + cfg.uncertainty_weight * unc_n
        + cfg.dist_weight * dist_n
        + cfg.behaviour_weight * beh_n
    ) / w_sum

    score_100 = round(float(np.clip(combined * 100.0, 0.0, 100.0)), 2)
    return {
        "novelty_score": score_100,
        "components": {
            "autoencoder_norm": round(ae_n, 4),
            "isolation_forest_norm": round(if_n, 4),
            "uncertainty_norm": round(unc_n, 4),
            "feature_distribution_norm": round(dist_n, 4),
            "behavioural_norm": round(beh_n, 4),
        },
        "interpretation": (
            "Elevated novelty indicates deviation from learned baselines and requires analyst investigation; "
            "it is not an automatic zero-day attack confirmation."
        ),
    }


def cluster_suspicious_flows(
    flows: List[Dict[str, Any]],
    eps: float = 0.85,
    min_samples: int = 2,
    prefer_hdbscan: bool = False,
) -> Dict[str, Any]:
    """Cluster suspicious/novel flows (ignoring routine benign flows) using DBSCAN/HDBSCAN + 2D PCA."""
    suspicious = [
        f
        for f in flows
        if f.get("detection_category") in {"SUSPICIOUS_UNKNOWN", "REQUIRES_INVESTIGATION"}
        or float(f.get("novelty_score", 0.0) or 0.0) >= 45.0
        or float(f.get("anomaly_score", 0.0) or 0.0) >= 0.50
    ]
    if not suspicious:
        return {"clusters": [], "noise_count": 0, "clustered_flow_count": 0, "algorithm": "none"}

    # Build numeric matrix safely
    numeric_keys = [
        "destination_port",
        "anomaly_score",
        "isolation_forest_score",
        "uncertainty",
        "risk_score",
        "novelty_score",
        "duration_us",
        "packet_count",
        "total_bytes",
    ]
    mat = np.zeros((len(suspicious), len(numeric_keys)), dtype=np.float64)
    for i, f in enumerate(suspicious):
        for j, k in enumerate(numeric_keys):
            val = f.get(k, 0.0)
            try:
                num = float(val if val is not None else 0.0)
            except (TypeError, ValueError):
                num = 0.0
            mat[i, j] = num if np.isfinite(num) else 0.0

    # Safe scaling (handles duplicate rows or zero-variance columns gracefully)
    try:
        scaled = RobustScaler().fit_transform(mat)
        scaled = np.nan_to_num(scaled, nan=0.0, posinf=0.0, neginf=0.0)
    except Exception as exc:
        logger.warning("Clustering scaler fallback due to %s", exc)
        scaled = mat

    # 2D PCA projection for visualization
    if len(suspicious) >= 2 and scaled.shape[1] >= 2 and float(np.var(scaled)) > 1e-12:
        try:
            coords_2d = PCA(n_components=2, random_state=42).fit_transform(scaled)
        except Exception:
            coords_2d = np.zeros((len(suspicious), 2), dtype=np.float64)
    else:
        coords_2d = np.zeros((len(suspicious), 2), dtype=np.float64)

    algo = "DBSCAN"
    labels: np.ndarray
    try:
        if prefer_hdbscan and HAS_HDBSCAN and len(suspicious) >= max(3, min_samples):
            algo = "HDBSCAN"
            labels = hdbscan.HDBSCAN(min_cluster_size=max(2, min_samples)).fit_predict(scaled)
        else:
            labels = DBSCAN(eps=eps, min_samples=max(1, min_samples)).fit_predict(scaled)
    except Exception as exc:
        logger.warning("Clustering failed (%s); falling back to single-cluster grouping", exc)
        labels = np.zeros(len(suspicious), dtype=np.int64)
        algo = "FALLBACK"

    clusters_map: Dict[int, List[int]] = {}
    noise_count = 0
    for idx, lbl in enumerate(labels):
        if int(lbl) == -1:
            noise_count += 1
            continue
        clusters_map.setdefault(int(lbl), []).append(idx)

    clusters_out: List[Dict[str, Any]] = []
    for cid, indices in sorted(clusters_map.items()):
        sub = [suspicious[i] for i in indices]
        src_ips = sorted({str(x.get("source_ip", "unknown")) for x in sub})
        dst_ips = sorted({str(x.get("destination_ip", "unknown")) for x in sub})
        protos = [str(x.get("protocol", "TCP")) for x in sub]
        proto_counts = dict(Counter(protos))
        ports = sorted({int(x.get("destination_port", 0) or 0) for x in sub})
        novelties = [float(x.get("novelty_score", round(float(x.get("anomaly_score", 0.0)) * 100.0, 2))) for x in sub]
        timestamps = [str(x.get("detected_at")) for x in sub if x.get("detected_at")]

        clusters_out.append(
            {
                "cluster_code": f"CLU-{uuid.uuid4().hex[:8].upper()}",
                "cluster_label": cid,
                "algorithm": algo,
                "flow_count": len(sub),
                "unique_source_ips": src_ips,
                "unique_destination_ips": dst_ips,
                "common_protocols": proto_counts,
                "target_ports": ports[:10],
                "novelty_score": round(float(np.mean(novelties)), 2) if novelties else 0.0,
                "max_novelty_score": round(float(np.max(novelties)), 2) if novelties else 0.0,
                "first_observed_at": min(timestamps) if timestamps else None,
                "last_observed_at": max(timestamps) if timestamps else None,
                "flow_ids": [x.get("id") for x in sub if x.get("id") is not None],
                "related_alerts": [x.get("alert_id") for x in sub if x.get("alert_id") is not None],
                "anomaly_evidence": {
                    "mean_ae_score": round(float(np.mean([float(x.get("anomaly_score", 0.0)) for x in sub])), 4),
                    "mean_iforest_score": round(
                        float(np.mean([float(x.get("isolation_forest_score", 0.0)) for x in sub])), 4
                    ),
                    "mean_uncertainty": round(float(np.mean([float(x.get("uncertainty", 0.0)) for x in sub])), 4),
                    "pattern_summary": (
                        f"{len(sub)} suspicious flows across {len(src_ips)} source(s) -> "
                        f"{len(dst_ips)} destination(s) using {list(proto_counts.keys())}"
                    ),
                },
                "visualization": [
                    {
                        "x": round(float(coords_2d[i, 0]), 4),
                        "y": round(float(coords_2d[i, 1]), 4),
                        "source_ip": suspicious[i].get("source_ip"),
                        "novelty_score": novelties[pos],
                    }
                    for pos, i in enumerate(indices)
                ],
            }
        )

    return {
        "clusters": clusters_out,
        "noise_count": noise_count,
        "clustered_flow_count": len(suspicious) - noise_count,
        "algorithm": algo,
    }


def run_unknown_attack_family_holdout_suite(
    df: pd.DataFrame,
    feature_cols: List[str],
    families_to_test: List[str],
    label_col: str = "__label__",
) -> Dict[str, Any]:
    """Leave-one-attack-family-out experiment measuring unknown recall, benign FPR, precision, latency, and cluster quality."""
    families_series = df[label_col].astype(str).map(map_attack_family)
    results: List[Dict[str, Any]] = []

    for held_out in families_to_test:
        held_mask = families_series == held_out
        benign_mask = families_series == "Benign"
        if int(held_mask.sum()) == 0:
            results.append({"family": held_out, "status": "SKIPPED", "reason": "Family not present in dataset"})
            continue

        train_df = df[~held_mask].copy()
        test_df = df[held_mask | benign_mask].copy()

        pipe = SentinelXPreprocessingPipeline(dataset_name=f"unknown-lofo-{held_out}")
        pipe.fit(train_df[feature_cols], train_df[label_col])
        X_train = pipe.transform_features(train_df[feature_cols])
        _, y_train_bin = pipe.transform_labels(train_df[label_col])
        X_test = pipe.transform_features(test_df[feature_cols])
        _, y_test_bin = pipe.transform_labels(test_df[label_col])

        # Fit supervised XGBoost on known classes + Isolation Forest on benign training flows
        n_val = max(1, int(0.15 * len(X_train)))
        xgb = XGBoostIDSModel(num_classes=2, n_estimators=60, max_depth=5)
        xgb.fit(
            X_train[:-n_val],
            y_train_bin[:-n_val],
            X_train[-n_val:],
            y_train_bin[-n_val:],
            feature_names=pipe.selected_feature_names_,
            class_names=["Benign", "Attack"],
        )
        X_benign_tr = X_train[y_train_bin == 0]
        iforest = IsolationForestAnomalyModel(n_estimators=100, max_samples=min(256, max(10, len(X_benign_tr))))
        iforest.fit(X_benign_tr, X_train[-n_val:], y_train_bin[-n_val:], feature_names=pipe.selected_feature_names_)

        t0 = time.perf_counter()
        sup_probs = xgb.predict_proba(X_test)
        anom_scores = iforest.anomaly_score(X_test)
        latency_ms = ((time.perf_counter() - t0) * 1000.0) / max(1, len(X_test))

        # Unknown threat flagged when either supervised detects attack OR novelty/anomaly >= 0.55
        y_pred_bin = ((sup_probs[:, 1] >= 0.5) | (anom_scores >= 0.55)).astype(np.int64)
        rates = compute_binary_error_rates(y_test_bin, y_pred_bin)
        unknown_recall = rates["tp"] / max(1, rates["tp"] + rates["fn"])
        unknown_precision = rates["tp"] / max(1, rates["tp"] + rates["fp"])

        # Cluster quality on flagged suspicious flows
        flagged_X = X_test[y_pred_bin == 1]
        cluster_sil: Optional[float] = None
        if len(flagged_X) >= 4:
            cl_labels = DBSCAN(eps=1.2, min_samples=2).fit_predict(flagged_X)
            valid_mask = cl_labels != -1
            if len(set(cl_labels[valid_mask])) >= 2 and int(valid_mask.sum()) >= 3:
                cluster_sil = round(float(silhouette_score(flagged_X[valid_mask], cl_labels[valid_mask])), 4)

        results.append(
            {
                "family": held_out,
                "status": "EVALUATED",
                "unknown_attack_recall": round(float(unknown_recall), 4),
                "benign_false_positive_rate": round(float(rates["false_positive_rate"]), 4),
                "unknown_threat_precision": round(float(unknown_precision), 4),
                "detection_latency_ms_per_flow": round(float(latency_ms), 4),
                "cluster_silhouette_score": cluster_sil,
                "test_samples": int(len(X_test)),
            }
        )

    return {"experiments": results}
