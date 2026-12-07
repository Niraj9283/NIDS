"""Threat Intelligence service with AbuseIPDB & VirusTotal adapters, privacy guardrails, caching, and rate limiting."""

from __future__ import annotations

import ipaddress
import time
from collections import deque
from datetime import datetime, timedelta, timezone
from typing import Any, Deque, Dict

import httpx
from sqlalchemy.orm import Session

from backend.app.config import get_settings
from backend.app.database import models


class ThreatIntelligenceService:
    """Enriches public IPs with external threat intelligence while protecting private/sensitive IPs."""

    def __init__(self) -> None:
        self._call_timestamps: Deque[float] = deque()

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
        return {
            "abuseipdb_configured": bool(settings.ABUSEIPDB_API_KEY.strip()),
            "virustotal_configured": bool(settings.VIRUSTOTAL_API_KEY.strip()),
            "cache_ttl_seconds": settings.THREAT_INTEL_CACHE_TTL_SECONDS,
            "rate_limit_per_min": settings.THREAT_INTEL_RATE_LIMIT_PER_MIN,
        }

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
        # Privacy guardrail: never transmit private, loopback, or reserved IPs to external APIs
        if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_reserved or ip_obj.is_multicast:
            local_events = db.query(models.IntrusionLog).filter(models.IntrusionLog.source_ip == ip_str).count()
            return {
                "ip_address": ip_str,
                "scope": "INTERNAL_PRIVATE",
                "external_lookup_skipped": True,
                "reason": "Private/loopback/reserved IP addresses are never sent to external threat intelligence services.",
                "local_intrusion_events": local_events,
                "provider": "local_telemetry",
                "configured": True,
            }

        # Check DB cache first
        now = datetime.now(timezone.utc)
        cached = (
            db.query(models.ThreatIntelligenceRecord)
            .filter(
                models.ThreatIntelligenceRecord.ip_address == ip_str,
                models.ThreatIntelligenceRecord.expires_at > now,
            )
            .order_by(models.ThreatIntelligenceRecord.id.desc())
            .first()
        )
        if cached is not None:
            return {
                "ip_address": cached.ip_address,
                "scope": "PUBLIC",
                "cached": True,
                "provider": cached.provider,
                "is_malicious": cached.is_malicious,
                "reputation_score": cached.reputation_score,
                "country": cached.country,
                "isp": cached.isp,
                "usage_type": cached.usage_type,
                "categories": cached.categories_json,
                "last_checked_at": cached.last_checked_at.isoformat(),
                "configured": True,
            }

        settings = get_settings()
        has_abuse = bool(settings.ABUSEIPDB_API_KEY.strip())
        has_vt = bool(settings.VIRUSTOTAL_API_KEY.strip())
        if not has_abuse and not has_vt:
            local_events = db.query(models.IntrusionLog).filter(models.IntrusionLog.source_ip == ip_str).count()
            return {
                "ip_address": ip_str,
                "scope": "PUBLIC",
                "configured": False,
                "provider": "none",
                "message": "External threat intelligence enrichment is not configured (set ABUSEIPDB_API_KEY or VIRUSTOTAL_API_KEY in .env).",
                "local_intrusion_events": local_events,
                "is_malicious": None,
                "reputation_score": None,
            }

        self._check_rate_limit()
        ttl = timedelta(seconds=settings.THREAT_INTEL_CACHE_TTL_SECONDS)

        if has_abuse:
            async with httpx.AsyncClient(timeout=10.0) as client:
                resp = await client.get(
                    "https://api.abuseipdb.com/api/v2/check",
                    headers={"Key": settings.ABUSEIPDB_API_KEY, "Accept": "application/json"},
                    params={"ipAddress": ip_str, "maxAgeInDays": 90},
                )
                resp.raise_for_status()
                data = resp.json().get("data", {})
            score = float(data.get("abuseConfidenceScore", 0.0))
            rec = models.ThreatIntelligenceRecord(
                ip_address=ip_str,
                provider="abuseipdb",
                is_malicious=score >= 50.0,
                reputation_score=score,
                country=data.get("countryCode"),
                isp=data.get("isp"),
                usage_type=data.get("usageType"),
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
                "configured": True,
                "provider": "abuseipdb",
                "is_malicious": rec.is_malicious,
                "reputation_score": rec.reputation_score,
                "country": rec.country,
                "isp": rec.isp,
                "usage_type": rec.usage_type,
                "last_checked_at": rec.last_checked_at.isoformat(),
            }

        # VirusTotal fallback
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.get(
                f"https://www.virustotal.com/api/v3/ip_addresses/{ip_str}",
                headers={"x-apikey": settings.VIRUSTOTAL_API_KEY},
            )
            resp.raise_for_status()
            attrs = resp.json().get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        malicious_votes = int(stats.get("malicious", 0))
        rec = models.ThreatIntelligenceRecord(
            ip_address=ip_str,
            provider="virustotal",
            is_malicious=malicious_votes > 0,
            reputation_score=float(malicious_votes),
            country=attrs.get("country"),
            isp=attrs.get("as_owner"),
            categories_json=[],
            raw_metadata_json={"last_analysis_stats": stats},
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
            "configured": True,
            "provider": "virustotal",
            "is_malicious": rec.is_malicious,
            "reputation_score": rec.reputation_score,
            "country": rec.country,
            "isp": rec.isp,
            "last_checked_at": rec.last_checked_at.isoformat(),
        }


threat_intel_service = ThreatIntelligenceService()
