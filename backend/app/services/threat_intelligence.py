"""Threat Intelligence service with AbuseIPDB & VirusTotal adapters, retries, quota tracking, and caching."""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import time
from collections import deque
from datetime import datetime, timedelta, timezone
from typing import Any, Deque, Dict, Optional

import httpx
from sqlalchemy.orm import Session

from backend.app.config import get_settings
from backend.app.database import models

logger = logging.getLogger(__name__)


def is_public_ip(ip_address: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_address.strip())
    except ValueError:
        return False
    return not (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_reserved
        or ip_obj.is_multicast
    )


class ThreatIntelligenceService:
    """Enriches public IPs with external threat intelligence while protecting private/sensitive IPs."""

    def __init__(self) -> None:
        self._call_timestamps: Deque[float] = deque()
        self._total_queries: int = 0
        self._cache_hits: int = 0
        self._error_count: int = 0
        self._last_error: Optional[str] = None

    def _check_rate_limit(self) -> None:
        settings = get_settings()
        now = time.time()
        while self._call_timestamps and self._call_timestamps[0] < now - 60.0:
            self._call_timestamps.popleft()
        if len(self._call_timestamps) >= settings.THREAT_INTEL_RATE_LIMIT_PER_MIN:
            raise RuntimeError("Threat intelligence external API rate limit reached. Try again shortly.")
        self._call_timestamps.append(now)

    def get_provider_status(self) -> Dict[str, Any]:
        settings = get_settings()
        now = time.time()
        while self._call_timestamps and self._call_timestamps[0] < now - 60.0:
            self._call_timestamps.popleft()
        return {
            "abuseipdb_configured": bool(settings.ABUSEIPDB_API_KEY.strip()),
            "virustotal_configured": bool(settings.VIRUSTOTAL_API_KEY.strip()),
            "cache_ttl_seconds": settings.THREAT_INTEL_CACHE_TTL_SECONDS,
            "rate_limit_per_min": settings.THREAT_INTEL_RATE_LIMIT_PER_MIN,
            "quota": {
                "queries_last_minute": len(self._call_timestamps),
                "total_queries": self._total_queries,
                "cache_hits": self._cache_hits,
                "errors": self._error_count,
                "last_error": self._last_error,
            },
        }

    async def _request_with_retry(
        self,
        url: str,
        headers: Dict[str, str],
        params: Optional[Dict[str, Any]] = None,
        max_retries: int = 2,
    ) -> Dict[str, Any]:
        last_exc: Optional[Exception] = None
        for attempt in range(max_retries + 1):
            try:
                async with httpx.AsyncClient(timeout=8.0) as client:
                    resp = await client.get(url, headers=headers, params=params)
                    resp.raise_for_status()
                    payload = resp.json()
                    if not isinstance(payload, dict) or not isinstance(payload.get("data"), dict):
                        raise ValueError("Invalid provider response format: missing 'data' object.")
                    return payload
            except (httpx.RequestError, httpx.HTTPStatusError, ValueError) as exc:
                last_exc = exc
                if isinstance(exc, httpx.HTTPStatusError) and exc.response.status_code in {400, 401, 403, 404, 429}:
                    break
                if attempt < max_retries:
                    await asyncio.sleep(0.15 * (2**attempt))
        raise RuntimeError(f"Threat intel provider request failed: {last_exc}")

    async def lookup_ip(
        self,
        db: Session,
        ip_address: str,
        user_id: int | None = None,
    ) -> Dict[str, Any]:
        try:
            ip_obj = ipaddress.ip_address(ip_address.strip())
        except ValueError as exc:
            raise ValueError(f"Invalid IP address: {ip_address}") from exc

        ip_str = str(ip_obj)
        now = datetime.now(timezone.utc)

        # Privacy guardrail: never transmit private, loopback, or reserved IPs to external APIs
        if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_reserved or ip_obj.is_multicast:
            local_events = db.query(models.IntrusionLog).filter(models.IntrusionLog.source_ip == ip_str).count()
            return {
                "ip_address": ip_str,
                "scope": "INTERNAL_PRIVATE",
                "external_lookup_skipped": True,
                "cache_status": "SKIPPED_PRIVATE",
                "reason": "Private/loopback/reserved IP addresses are never sent to external threat intelligence services.",
                "local_intrusion_events": local_events,
                "provider": "local_telemetry",
                "reputation_score": None,
                "confidence": "LOCAL_ONLY",
                "lookup_timestamp": now.isoformat(),
                "provider_error": None,
                "configured": True,
            }

        # Check DB cache first
        latest = (
            db.query(models.ThreatIntelligenceRecord)
            .filter(models.ThreatIntelligenceRecord.ip_address == ip_str)
            .order_by(models.ThreatIntelligenceRecord.id.desc())
            .first()
        )
        cache_expired = False
        if latest is not None and latest.expires_at is not None:
            exp = latest.expires_at if latest.expires_at.tzinfo else latest.expires_at.replace(tzinfo=timezone.utc)
            if exp > now:
                self._cache_hits += 1
                return {
                    "ip_address": latest.ip_address,
                    "scope": "PUBLIC",
                    "cached": True,
                    "cache_status": "HIT",
                    "provider": latest.provider,
                    "is_malicious": latest.is_malicious,
                    "reputation_score": latest.reputation_score,
                    "confidence": "HIGH" if latest.reputation_score is not None else "UNKNOWN",
                    "country": latest.country,
                    "isp": latest.isp,
                    "usage_type": latest.usage_type,
                    "categories": latest.categories_json,
                    "lookup_timestamp": latest.last_checked_at.isoformat(),
                    "last_checked_at": latest.last_checked_at.isoformat(),
                    "provider_error": None,
                    "configured": True,
                }
            cache_expired = True

        settings = get_settings()
        has_abuse = bool(settings.ABUSEIPDB_API_KEY.strip())
        has_vt = bool(settings.VIRUSTOTAL_API_KEY.strip())
        if not has_abuse and not has_vt:
            local_events = db.query(models.IntrusionLog).filter(models.IntrusionLog.source_ip == ip_str).count()
            return {
                "ip_address": ip_str,
                "scope": "PUBLIC",
                "configured": False,
                "cached": False,
                "cache_status": "EXPIRED" if cache_expired else "UNCONFIGURED",
                "provider": "none",
                "message": "External threat intelligence enrichment is not configured; missing intelligence does NOT prove this IP is safe.",
                "local_intrusion_events": local_events,
                "is_malicious": None,
                "reputation_score": None,
                "confidence": "NONE",
                "lookup_timestamp": now.isoformat(),
                "provider_error": None,
            }

        self._check_rate_limit()
        ttl = timedelta(seconds=settings.THREAT_INTEL_CACHE_TTL_SECONDS)
        self._total_queries += 1

        try:
            if has_abuse:
                payload = await self._request_with_retry(
                    "https://api.abuseipdb.com/api/v2/check",
                    headers={"Key": settings.ABUSEIPDB_API_KEY, "Accept": "application/json"},
                    params={"ipAddress": ip_str, "maxAgeInDays": 90},
                )
                data = payload["data"]
                score = float(data.get("abuseConfidenceScore", 0.0))
                provider_name = "abuseipdb"
                country = data.get("countryCode")
                isp = data.get("isp")
                usage_type = data.get("usageType")
            else:
                payload = await self._request_with_retry(
                    f"https://www.virustotal.com/api/v3/ip_addresses/{ip_str}",
                    headers={"x-apikey": settings.VIRUSTOTAL_API_KEY},
                )
                data = payload["data"]
                attrs = data.get("attributes", {})
                stats = attrs.get("last_analysis_stats", {}) if isinstance(attrs, dict) else {}
                mal = int(stats.get("malicious", 0))
                susp = int(stats.get("suspicious", 0))
                total_eng = max(1, sum(int(v) for v in stats.values() if isinstance(v, (int, float))))
                score = round(((mal + 0.5 * susp) / total_eng) * 100.0, 2)
                provider_name = "virustotal"
                country = attrs.get("country") if isinstance(attrs, dict) else None
                isp = attrs.get("as_owner") if isinstance(attrs, dict) else None
                usage_type = None
        except Exception as exc:
            self._error_count += 1
            self._last_error = str(exc)
            logger.warning("Threat intelligence lookup failed for %s: %s", ip_str, exc)
            return {
                "ip_address": ip_str,
                "scope": "PUBLIC",
                "configured": True,
                "cached": False,
                "cache_status": "ERROR",
                "provider": "abuseipdb" if has_abuse else "virustotal",
                "is_malicious": None,
                "reputation_score": None,
                "confidence": "UNAVAILABLE",
                "lookup_timestamp": now.isoformat(),
                "provider_error": str(exc),
                "message": "Provider unavailable; missing intelligence does NOT prove this IP is safe.",
            }

        rec = models.ThreatIntelligenceRecord(
            ip_address=ip_str,
            provider=provider_name,
            is_malicious=score >= 50.0,
            reputation_score=score,
            country=country,
            isp=isp,
            usage_type=usage_type,
            categories_json=[],
            raw_metadata_json=data,
            investigated_by_id=user_id,
            expires_at=now + ttl,
        )
        db.add(rec)
        db.commit()
        db.refresh(rec)
        return {
            "ip_address": ip_str,
            "scope": "PUBLIC",
            "cached": False,
            "cache_status": "EXPIRED" if cache_expired else "MISS",
            "provider": provider_name,
            "is_malicious": rec.is_malicious,
            "reputation_score": score,
            "confidence": "HIGH",
            "country": country,
            "isp": isp,
            "usage_type": usage_type,
            "lookup_timestamp": rec.last_checked_at.isoformat(),
            "last_checked_at": rec.last_checked_at.isoformat(),
            "provider_error": None,
            "configured": True,
        }


threat_intel_service = ThreatIntelligenceService()
