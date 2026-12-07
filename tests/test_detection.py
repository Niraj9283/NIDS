"""Tests for all 4 AI models, SHAP explainability, risk scoring, and unavailable-model safety."""

from __future__ import annotations

import numpy as np
import pandas as pd
import pytest

from ai_engine.explainability.explanation_service import generate_human_explanation
from ai_engine.explainability.shap_explainer import ShapFeatureExplainer
from ai_engine.feature_extraction.network_features import CIC_FLOW_FEATURES
from ai_engine.models.autoencoder.model import AutoencoderAnomalyModel
from ai_engine.models.ft_transformer.model import FTTransformerIDSModel
from ai_engine.models.lstm.model import LSTMIDSModel, build_ordered_sequences
from ai_engine.models.xgboost.model import XGBoostIDSModel
from ai_engine.preprocessing.adapters import generate_synthetic_sample_dataset
from ai_engine.preprocessing.pipeline import SentinelXPreprocessingPipeline
from backend.app.services.detection_service import HybridDetectionService, ModelUnavailableError
from backend.app.services.model_manager import model_manager


def test_all_four_models_and_shap_on_synthetic_data(tmp_path):
    csv_path = generate_synthetic_sample_dataset(tmp_path, n_rows=180)
    df = pd.read_csv(csv_path)
    X_df = df[CIC_FLOW_FEATURES]
    y = df["Label"]

    train_X, val_X, test_X = X_df.iloc[:110], X_df.iloc[110:145], X_df.iloc[145:]
    train_y, val_y, test_y = y.iloc[:110], y.iloc[110:145], y.iloc[145:]

    pipe = SentinelXPreprocessingPipeline(dataset_name="SYNTHETIC_TEST")
    X_tr, y_tr, y_tr_bin = pipe.fit_transform(train_X, train_y)
    X_va = pipe.transform_features(val_X)
    y_va, y_va_bin = pipe.transform_labels(val_y)
    X_te = pipe.transform_features(test_X)
    y_te, y_te_bin = pipe.transform_labels(test_y)

    n_feat = X_tr.shape[1]
    n_cls = len(pipe.label_encoder.classes_)

    # 1. XGBoost
    xgb = XGBoostIDSModel(num_classes=n_cls, n_estimators=20, max_depth=4, use_gpu=False)
    xgb.fit(X_tr, y_tr, X_va, y_va, feature_names=pipe.selected_feature_names_, class_names=pipe.label_encoder.classes_)
    xgb_probs = xgb.predict_proba(X_te)
    assert xgb_probs.shape == (len(X_te), n_cls)
    xgb.save(tmp_path / "xgb")
    xgb_loaded = XGBoostIDSModel.load(tmp_path / "xgb")
    assert np.allclose(xgb_probs, xgb_loaded.predict_proba(X_te), atol=1e-5)

    # 2. FT-Transformer
    ft = FTTransformerIDSModel(num_features=n_feat, num_classes=n_cls, d_token=16, n_layers=1, n_heads=2, epochs=2, batch_size=32, use_gpu=False)
    ft.fit(X_tr, y_tr, X_va, y_va, feature_names=pipe.selected_feature_names_, class_names=pipe.label_encoder.classes_)
    ft_probs = ft.predict_proba(X_te)
    assert ft_probs.shape == (len(X_te), n_cls)
    ft.save(tmp_path / "ft")
    assert FTTransformerIDSModel.load(tmp_path / "ft", use_gpu=False).predict_proba(X_te).shape == (len(X_te), n_cls)

    # 3. LSTM
    X_tr_seq, y_tr_seq = build_ordered_sequences(X_tr, y_tr, seq_len=5, stride=1)
    X_va_seq, y_va_seq = build_ordered_sequences(X_va, y_va, seq_len=5, stride=1)
    lstm = LSTMIDSModel(num_features=n_feat, num_classes=n_cls, seq_len=5, hidden_dim=24, num_layers=1, epochs=2, batch_size=32, use_gpu=False)
    lstm.fit(X_tr_seq, y_tr_seq, X_va_seq, y_va_seq, feature_names=pipe.selected_feature_names_, class_names=pipe.label_encoder.classes_)
    assert lstm.predict_proba(X_te).shape == (len(X_te), n_cls)

    # 4. Autoencoder
    ae = AutoencoderAnomalyModel(input_dim=n_feat, latent_dim=8, epochs=3, batch_size=32, use_gpu=False)
    ae.fit(X_tr[y_tr_bin == 0], X_va, y_va_bin, feature_names=pipe.selected_feature_names_)
    scores = ae.anomaly_score(X_te)
    assert scores.shape == (len(X_te),)
    assert np.all((scores >= 0.0) & (scores <= 1.0))

    # 5. SHAP Explainability
    explainer = ShapFeatureExplainer(xgb, pipe.selected_feature_names_)
    contribs = explainer.explain_instance(X_te[0], predicted_class_idx=int(np.argmax(xgb_probs[0])), top_k=5)
    assert len(contribs) == 5
    exp_doc = generate_human_explanation(contribs, test_X.iloc[0].to_dict(), "Malicious", float(scores[0]))
    assert len(exp_doc["reasons"]) > 0


def test_detection_service_raises_when_no_models_loaded(monkeypatch):
    monkeypatch.setattr(model_manager, "pipeline", None)
    monkeypatch.setattr(model_manager, "xgboost", None)
    monkeypatch.setattr(model_manager, "ft_transformer", None)
    monkeypatch.setattr(model_manager, "lstm", None)
    monkeypatch.setattr(model_manager, "_loaded", True)

    with pytest.raises(ModelUnavailableError):
        HybridDetectionService._validate_models_ready()
