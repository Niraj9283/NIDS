"""Tests for SHAP caching/failure, MITRE evidence levels, mocked Threat Intel, and incident enrichment."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import numpy as np
import pytest

from ai_engine.explainability.explanation_service import generate_human_explanation
from ai_engine.explainability.mitre_mapper import map_detection_to_mitre
from ai_engine.explainability.shap_explainer import ShapFeatureExplainer
from backend.app.database import connection, models
from backend.app.services.threat_intelligence import ThreatIntelligenceService


def test_shap_unsupported_model_and_failure_never_fabricates():
    class _BrokenXgb:
        model = object()

    exp = ShapFeatureExplainer(_BrokenXgb(), ["Destination Port", "Flow Duration"])
    vec = np.array([0.5, 1.2], dtype=np.float32)

    # Unsupported model returns explanation_available=False with limitation
    unsup = exp.explain_with_metadata(vec, 0, model_name="lstm")
    assert unsup["explanation_available"] is False
    assert unsup["contributions"] == []
    assert "not supported" in unsup["limitation"]

    # SHAP failure returns empty contributions without fabricating values
    failed = exp.explain_with_metadata(vec, 0, model_name="xgboost")
    assert failed["explanation_available"] is False
    assert failed["contributions"] == []
    assert "no fabricated attributions" in failed["limitation"]

    # Positive & negative contributions separated in human explanation
    human = generate_human_explanation(
        shap_contributions=[
            {"feature": "Destination Port", "shap_value": 0.42, "scaled_value": 1.1, "direction": "increases_risk"},
            {"feature": "Flow Duration", "shap_value": -0.15, "scaled_value": -0.6, "direction": "decreases_risk"},
        ],
        raw_features={"Destination Port": 443, "Flow Duration": 1200},
        prediction="KNOWN_ATTACK (DDoS)",
        anomaly_score=0.2,
        confidence=0.92,
    )
    assert len(human["positive_contributions"]) == 1
    assert len(human["negative_contributions"]) == 1
    assert human["confidence"] == 0.92
    assert human["limitations"]


def test_mitre_mapper_distinguishes_observed_inferred_and_confirmed():
    # Classifier-only prediction without observed flags/rates -> INFERRED_TECHNIQUE (never ANALYST_CONFIRMED)
    inferred_only = map_detection_to_mitre(
        detection_category="KNOWN_ATTACK",
        attack_label="Bot",
        features={"Destination Port": 8080},
        rule_triggers=[],
        behaviour_deviations=[],
    )
    assert len(inferred_only) == 1
    assert inferred_only[0]["mapping_method"] == "INFERRED_TECHNIQUE"
    assert inferred_only[0]["evidence_type"] == "INFERRED"

    # Observed flags + classifier -> OBSERVED_AND_INFERRED
    obs_inf = map_detection_to_mitre(
        detection_category="KNOWN_ATTACK",
        attack_label="PortScan",
        features={"SYN Flag Count": 5, "RST Flag Count": 3, "Destination Port": 22},
        rule_triggers=[],
        behaviour_deviations=[],
        related_alerts=[101],
    )
    assert obs_inf[0]["mapping_method"] == "OBSERVED_AND_INFERRED"
    assert obs_inf[0]["related_alerts"] == [101]

    # Analyst confirmation -> ANALYST_CONFIRMED
    confirmed = map_detection_to_mitre(
        detection_category="KNOWN_ATTACK",
        attack_label="PortScan",
        features={"SYN Flag Count": 1, "RST Flag Count": 1},
        rule_triggers=[],
        behaviour_deviations=[],
        analyst_confirmed_techniques=["T1046"],
    )
    assert confirmed[0]["mapping_method"] == "ANALYST_CONFIRMED"


@pytest.mark.asyncio
async def test_threat_intel_mocked_providers_cache_rate_limit_and_errors(client, monkeypatch):
    monkeypatch.setenv("ABUSEIPDB_API_KEY", "test-abuse-key")
    monkeypatch.setenv("THREAT_INTEL_RATE_LIMIT_PER_MIN", "3")
    from backend.app.config import get_settings

    get_settings.cache_clear()
    svc = ThreatIntelligenceService()
    db = connection.SessionLocal()
    try:
        # 1. Invalid IP
        with pytest.raises(ValueError):
            await svc.lookup_ip(db, "not-an-ip")

        # 2. Private IP skipped
        priv = await svc.lookup_ip(db, "192.168.1.50")
        assert priv["external_lookup_skipped"] is True
        assert priv["cache_status"] == "SKIPPED_PRIVATE"

        # 3. API unavailable (network error) -> graceful degradation
        with patch("httpx.AsyncClient.get", side_effect=httpx.ConnectError("Connection refused")):
            err_res = await svc.lookup_ip(db, "8.8.4.4")
        assert err_res["cache_status"] == "ERROR"
        assert err_res["provider_error"] is not None
        assert err_res["is_malicious"] is None

        # 4. Invalid API response -> graceful error
        bad_resp = MagicMock()
        bad_resp.raise_for_status = MagicMock()
        bad_resp.json.return_value = {"unexpected": "schema"}
        with patch("httpx.AsyncClient.get", new=AsyncMock(return_value=bad_resp)):
            inv_res = await svc.lookup_ip(db, "8.8.8.8")
        assert inv_res["cache_status"] == "ERROR"

        # 5. Valid AbuseIPDB response -> cached HIT on second lookup
        good_resp = MagicMock()
        good_resp.raise_for_status = MagicMock()
        good_resp.json.return_value = {
            "data": {"abuseConfidenceScore": 85, "countryCode": "US", "isp": "ExampleNet", "usageType": "Data Center"}
        }
        with patch("httpx.AsyncClient.get", new=AsyncMock(return_value=good_resp)):
            hit1 = await svc.lookup_ip(db, "93.184.216.34")
        assert hit1["cache_status"] == "MISS"
        assert hit1["is_malicious"] is True
        assert hit1["reputation_score"] == 85.0

        # Second call hits DB cache (no HTTP call)
        hit2 = await svc.lookup_ip(db, "93.184.216.34")
        assert hit2["cache_status"] == "HIT"
        assert hit2["cached"] is True

        # 6. Expired cache triggers fresh lookup
        rec = (
            db.query(models.ThreatIntelligenceRecord)
            .filter(models.ThreatIntelligenceRecord.ip_address == "93.184.216.34")
            .order_by(models.ThreatIntelligenceRecord.id.desc())
            .first()
        )
        rec.expires_at = datetime.now(timezone.utc) - timedelta(minutes=5)
        db.commit()

        # Rate limit check: already made 3 external calls above -> 4th raises RuntimeError
        with pytest.raises(RuntimeError, match="rate limit"):
            await svc.lookup_ip(db, "93.184.216.34")
    finally:
        db.close()


def test_incident_automatic_enrichment_on_create(client, super_admin_headers, monkeypatch):
    monkeypatch.setenv("ABUSEIPDB_API_KEY", "test-abuse-key")
    from backend.app.config import get_settings

    get_settings.cache_clear()
    good_resp = MagicMock()
    good_resp.raise_for_status = MagicMock()
    good_resp.json.return_value = {
        "data": {"abuseConfidenceScore": 92, "countryCode": "DE", "isp": "HostX", "usageType": "Server"}
    }

    with patch("httpx.AsyncClient.get", new=AsyncMock(return_value=good_resp)):
        res = client.post(
            "/api/incidents",
            json={
                "title": "Public Scanner Incident",
                "summary": "Repeated probes from public IP",
                "severity": "HIGH",
                "primary_source_ip": "1.1.1.1",
            },
            headers=super_admin_headers,
        )
    assert res.status_code == 201
    data = res.json()
    assert len(data["ip_reputation"]) == 1
    assert data["ip_reputation"][0]["is_malicious"] is True
    assert data["ip_reputation"][0]["reputation_score"] == 92.0
