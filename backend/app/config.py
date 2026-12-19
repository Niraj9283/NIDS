"""Centralized Pydantic settings configuration for SentinelX."""

from __future__ import annotations

import os
import secrets
from functools import lru_cache
from pathlib import Path
from typing import List

from pydantic import Field, model_validator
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
    APP_ENV: str = "development"  # development | testing | production
    DEBUG: bool = False
    AUTH_REQUIRED: bool = True

    # Security / JWT / Encryption (ephemeral random key in dev if env unset; explicit strong keys required in production)
    SECRET_KEY: str = Field(default_factory=lambda: secrets.token_hex(32))
    ENCRYPTION_KEY: str = Field(default_factory=lambda: secrets.token_hex(32))
    JWT_ALGORITHM: str = "HS256"
    JWT_ISSUER: str = "sentinelx-auth"
    JWT_AUDIENCE: str = "sentinelx-api"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 15
    REFRESH_TOKEN_EXPIRE_DAYS: int = 7
    PASSWORD_RESET_EXPIRE_MINUTES: int = 30
    EMAIL_VERIFICATION_EXPIRE_HOURS: int = 24
    MAX_FAILED_LOGIN_ATTEMPTS: int = 5
    ACCOUNT_LOCKOUT_MINUTES: int = 15
    COOKIE_SECURE: bool = False
    COOKIE_SAMESITE: str = "lax"
    EMAIL_VERIFICATION_REQUIRED: bool = False

    @model_validator(mode="after")
    def validate_production_secret(self) -> "Settings":
        env = self.APP_ENV.lower()
        if env not in {"development", "testing", "production"}:
            raise ValueError(f"Unsupported APP_ENV '{self.APP_ENV}'. Expected development, testing, or production.")
        if env == "production":
            if len(self.SECRET_KEY) < 32 or "replace-with" in self.SECRET_KEY or "dev-only" in self.SECRET_KEY:
                raise ValueError("SECRET_KEY must be set to a strong >=32-char secret in production.")
            if not self.AUTH_REQUIRED:
                raise ValueError("AUTH_REQUIRED must be true in production.")
            if "*" in self.cors_origins_list:
                raise ValueError("Wildcard CORS_ORIGINS ('*') is prohibited in production.")
        return self

    # Database & Connection Pooling
    DATABASE_URL: str = f"sqlite:///{(_RUNTIME_DATA_DIR / 'sentinelx_local.db').as_posix()}"
    POSTGRES_HOST: str = "localhost"
    POSTGRES_PORT: int = 5432
    POSTGRES_DB: str = "sentinelx"
    POSTGRES_USER: str = "sentinelx_user"
    POSTGRES_PASSWORD: str = ""
    DB_POOL_SIZE: int = 10
    DB_MAX_OVERFLOW: int = 20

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
    DEFAULT_MONITOR_INTERFACE: str = ""
    PACKET_QUEUE_MAXSIZE: int = 10_000
    FLOW_TIMEOUT_SECONDS: float = 120.0
    ACTIVE_FLOW_TIMEOUT_SECONDS: float = 120.0
    ALLOW_SAMPLE_MODE: bool = True

    # Logging & Rotation
    LOG_LEVEL: str = "INFO"
    LOG_DIR: str = str(_RUNTIME_DATA_DIR / "logs")
    LOG_MAX_BYTES: int = 5 * 1024 * 1024
    LOG_BACKUP_COUNT: int = 5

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
