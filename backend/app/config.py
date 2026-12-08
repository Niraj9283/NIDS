"""Centralized Pydantic settings configuration for SentinelX."""

from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path
from typing import List

from pydantic_settings import BaseSettings, SettingsConfigDict


BASE_DIR = Path(__file__).resolve().parents[2]
IS_VERCEL = bool(os.getenv("VERCEL") or os.getenv("VERCEL_ENV"))
_RUNTIME_DATA_DIR = Path("/tmp/sentinelx") if IS_VERCEL else BASE_DIR


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=str(BASE_DIR / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    APP_NAME: str = "SentinelX"
    APP_ENV: str = "development"
    DEBUG: bool = False
    AUTH_REQUIRED: bool = False

    # Security / JWT (development default generated dynamically if env unset; set SECRET_KEY in production)
    SECRET_KEY: str = "sentinelx-dev-only-secret-change-in-production-64chars-min"
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60
    REFRESH_TOKEN_EXPIRE_DAYS: int = 7

    # Database
    DATABASE_URL: str = f"sqlite:///{(_RUNTIME_DATA_DIR / 'sentinelx_local.db').as_posix()}"
    POSTGRES_HOST: str = "localhost"
    POSTGRES_PORT: int = 5432
    POSTGRES_DB: str = "sentinelx"
    POSTGRES_USER: str = "sentinelx_user"
    POSTGRES_PASSWORD: str = ""

    # Redis
    REDIS_URL: str = "redis://localhost:6379/0"

    # CORS
    CORS_ORIGINS: str = "http://localhost:5173,http://127.0.0.1:5173"

    # Paths
    MODEL_DIR: str = str(BASE_DIR / "saved_models")
    DATASET_RAW_DIR: str = str(_RUNTIME_DATA_DIR / "datasets" / "raw")
    DATASET_PROCESSED_DIR: str = str(_RUNTIME_DATA_DIR / "datasets" / "processed")
    DATASET_SAMPLES_DIR: str = str(BASE_DIR / "datasets" / "samples")
    REPORTS_DIR: str = str(_RUNTIME_DATA_DIR / "reports")
    ENABLE_GPU: bool = True

    # Detection weights
    DETECTION_WEIGHT_XGBOOST: float = 0.45
    DETECTION_WEIGHT_FT_TRANSFORMER: float = 0.30
    DETECTION_WEIGHT_LSTM: float = 0.15
    DETECTION_WEIGHT_AUTOENCODER: float = 0.10

    # Monitoring
    PACKET_QUEUE_MAXSIZE: int = 10_000
    ALLOW_SAMPLE_MODE: bool = True

    # IPS
    IPS_MODE: str = "DETECTION_ONLY"
    FIREWALL_ADAPTER: str = "simulated"
    PROTECTED_MANAGEMENT_IPS: str = "127.0.0.1,::1"

    # Threat Intelligence (server-side only, never exposed to frontend)
    ABUSEIPDB_API_KEY: str = ""
    VIRUSTOTAL_API_KEY: str = ""
    THREAT_INTEL_CACHE_TTL_SECONDS: int = 3600
    THREAT_INTEL_RATE_LIMIT_PER_MIN: int = 30

    @property
    def cors_origins_list(self) -> List[str]:
        return [o.strip() for o in self.CORS_ORIGINS.split(",") if o.strip()]

    @property
    def protected_ips_set(self) -> set[str]:
        return {ip.strip() for ip in self.PROTECTED_MANAGEMENT_IPS.split(",") if ip.strip()}


@lru_cache()
def get_settings() -> Settings:
    return Settings()
