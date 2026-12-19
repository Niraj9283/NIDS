"""Pydantic request and response schemas for SentinelX APIs."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, EmailStr, Field, field_validator, model_validator


# --- Auth ---
class UserRegisterRequest(BaseModel):
    username: str = Field(min_length=3, max_length=64, pattern=r"^[a-zA-Z0-9_.-]+$")
    email: EmailStr
    full_name: str = Field(min_length=2, max_length=120)
    password: str = Field(min_length=8, max_length=128)

    @field_validator("password")
    @classmethod
    def validate_password_strength(cls, v: str) -> str:
        if not any(c.isupper() for c in v) or not any(c.isdigit() for c in v):
            raise ValueError("Password must include at least one uppercase letter and one digit.")
        return v


class UserLoginRequest(BaseModel):
    email: Optional[EmailStr] = None
    username: Optional[str] = None
    password: str

    @model_validator(mode="after")
    def require_email_or_username(self) -> "UserLoginRequest":
        if not (self.email and self.email.strip()) and not (self.username and self.username.strip()):
            raise ValueError("Email or username is required.")
        return self


class RefreshTokenRequest(BaseModel):
    refresh_token: Optional[str] = None


class ForgotPasswordRequest(BaseModel):
    email: EmailStr


class ResetPasswordRequest(BaseModel):
    token: str = Field(min_length=16, max_length=256)
    new_password: str = Field(min_length=8, max_length=128)

    @field_validator("new_password")
    @classmethod
    def validate_new_password_strength(cls, v: str) -> str:
        if not any(c.isupper() for c in v) or not any(c.isdigit() for c in v):
            raise ValueError("Password must include at least one uppercase letter and one digit.")
        return v


class VerifyEmailRequest(BaseModel):
    token: str = Field(min_length=16, max_length=256)


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(min_length=1, max_length=128)
    new_password: str = Field(min_length=8, max_length=128)

    @field_validator("new_password")
    @classmethod
    def validate_change_password_strength(cls, v: str) -> str:
        if not any(c.isupper() for c in v) or not any(c.isdigit() for c in v):
            raise ValueError("Password must include at least one uppercase letter and one digit.")
        return v


class ProfileUpdateRequest(BaseModel):
    full_name: str = Field(min_length=2, max_length=120)


class UserResponse(BaseModel):
    id: int
    username: str
    email: str
    full_name: str
    role: str
    is_active: bool
    is_verified: bool = False
    created_at: datetime
    last_login_at: Optional[datetime] = None
    locked_until: Optional[datetime] = None

    model_config = {"from_attributes": True}


class TokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int
    session_id: str
    user: UserResponse


class UserRoleUpdateRequest(BaseModel):
    role: Optional[str] = Field(default=None, pattern=r"^(SUPER_ADMIN|SECURITY_ADMIN|SECURITY_ANALYST|VIEWER)$")
    is_active: Optional[bool] = None
    unlock: Optional[bool] = None


# --- Detection ---
class FlowPredictRequest(BaseModel):
    source_ip: str = Field(default="0.0.0.0", max_length=64)
    destination_ip: str = Field(default="0.0.0.0", max_length=64)
    source_port: int = Field(default=0, ge=0, le=65535)
    destination_port: int = Field(default=80, ge=0, le=65535)
    protocol: str = Field(default="TCP", max_length=16)
    features: Dict[str, float]
    is_synthetic_sample: bool = False


class DetectionResultResponse(BaseModel):
    id: Optional[int] = None
    flow_id: Optional[int] = None
    source_ip: str
    destination_ip: str
    protocol: str
    destination_port: int
    prediction: str
    attack_category: str
    confidence: float
    anomaly_score: float
    risk_score: int
    severity: str
    recommended_action: str
    is_synthetic_sample: bool = False
    explanation: Dict[str, Any] = Field(default_factory=dict)
    model_breakdown: Dict[str, Any] = Field(default_factory=dict)
    detected_at: Optional[datetime] = None


# --- Monitoring ---
class MonitoringStartRequest(BaseModel):
    interface: Optional[str] = None
    use_sample_mode: bool = False
    bpf_filter: Optional[str] = Field(default=None, max_length=255)
    max_queue_size: Optional[int] = Field(default=None, ge=100, le=200_000)
    active_timeout_sec: float = Field(default=15.0, ge=1.0, le=3600.0)
    idle_timeout_sec: float = Field(default=15.0, ge=1.0, le=3600.0)


class MonitoringSwitchRequest(BaseModel):
    interface: str = Field(min_length=1, max_length=128)
    bpf_filter: Optional[str] = Field(default=None, max_length=255)


# --- Alerts ---
class AlertUpdateRequest(BaseModel):
    status: Optional[str] = Field(default=None, pattern=r"^(OPEN|INVESTIGATING|RESOLVED|FALSE_POSITIVE)$")
    assigned_to_id: Optional[int] = None
    resolution_notes: Optional[str] = Field(default=None, max_length=2000)


class AlertResolveRequest(BaseModel):
    resolution_notes: str = Field(default="Resolved by analyst", max_length=2000)
    status: str = Field(default="RESOLVED", pattern=r"^(RESOLVED|FALSE_POSITIVE)$")


# --- Prevention ---
class BlockIPRequest(BaseModel):
    ip_address: str = Field(min_length=3, max_length=64)
    reason: str = Field(min_length=3, max_length=255)
    duration_minutes: Optional[int] = Field(default=60, ge=1, le=43200)
    confirmed: bool = False
    override_private: bool = False


class UnblockIPRequest(BaseModel):
    ip_address: str = Field(min_length=3, max_length=64)
    confirmed: bool = True


class PreventionRequestCreate(BaseModel):
    target_ip: str = Field(min_length=3, max_length=64)
    incident_id: Optional[int] = None
    detection_evidence: Dict[str, Any] = Field(default_factory=dict)
    threat_severity: str = Field(default="HIGH", pattern=r"^(LOW|MEDIUM|HIGH|CRITICAL)$")
    model_confidence: float = Field(default=0.85, ge=0.0, le=1.0)
    proposed_action: str = Field(default="BLOCK_IP", pattern=r"^(BLOCK_IP)$")
    reason: str = Field(min_length=3, max_length=255)
    duration_minutes: int = Field(default=60, ge=1, le=43200)


class PreventionApprovalRequest(BaseModel):
    confirmed: bool = True
    override_private: bool = False


class PreventionRejectRequest(BaseModel):
    reason: str = Field(min_length=3, max_length=255)


class PreventionModeRequest(BaseModel):
    ips_mode: str = Field(
        pattern=r"^(DETECTION_ONLY|SIMULATION|APPROVAL_REQUIRED|POLICY_CONTROLLED_AUTOMATION|ALERT_ONLY|MANUAL_PREVENTION|CONTROLLED_AUTOMATIC_PREVENTION)$"
    )


class EmergencyToggleRequest(BaseModel):
    disabled: bool
    reason: str = Field(default="Emergency operator override", min_length=3, max_length=255)
    rollback_active_blocks: bool = False


class AllowlistUpdateRequest(BaseModel):
    ip_address: str = Field(min_length=3, max_length=64)
    action: str = Field(default="ADD", pattern=r"^(ADD|REMOVE)$")


# --- Reports ---
class ReportGenerateRequest(BaseModel):
    report_type: str = Field(default="executive_summary", pattern=r"^(executive_summary|intrusion_csv|model_performance|incident_report)$")
    format: str = Field(default="pdf", pattern=r"^(pdf|csv)$")
    severity: Optional[str] = None
    attack_category: Optional[str] = None
    source_ip: Optional[str] = None
    prediction: Optional[str] = None
    days: int = Field(default=30, ge=1, le=365)


# --- Models ---
class ModelRetrainRequest(BaseModel):
    model_name: str = Field(default="all", pattern=r"^(all|xgboost|ft_transformer|lstm|autoencoder)$")
    dataset_name: str = Field(default="CIC-IDS2017")
    max_rows: int = Field(default=100_000, ge=1000, le=2_500_000)
    epochs: int = Field(default=8, ge=1, le=50)


class AutoencoderThresholdUpdate(BaseModel):
    threshold: float = Field(gt=0.0, le=1000.0)


# --- Settings ---
class SettingsUpdateRequest(BaseModel):
    ips_mode: Optional[str] = Field(
        default=None,
        pattern=r"^(DETECTION_ONLY|SIMULATION|APPROVAL_REQUIRED|POLICY_CONTROLLED_AUTOMATION|ALERT_ONLY|MANUAL_PREVENTION|CONTROLLED_AUTOMATIC_PREVENTION)$",
    )
    weight_xgboost: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    weight_ft_transformer: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    weight_lstm: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    weight_autoencoder: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    autoencoder_threshold: Optional[float] = Field(default=None, gt=0.0)


# --- Threat Intelligence ---
class ThreatIntelLookupRequest(BaseModel):
    ip_address: str = Field(min_length=3, max_length=64)


# --- Incidents ---
class IncidentCreateRequest(BaseModel):
    title: str = Field(min_length=3, max_length=200)
    summary: str = Field(min_length=3, max_length=2000)
    severity: str = Field(default="MEDIUM", pattern=r"^(INFORMATIONAL|LOW|MEDIUM|HIGH|CRITICAL)$")
    primary_source_ip: str = Field(min_length=3, max_length=64)


class IncidentUpdateRequest(BaseModel):
    status: Optional[str] = Field(
        default=None,
        pattern=r"^(NEW|OPEN|TRIAGED|INVESTIGATING|CONTAINMENT_PENDING|CONTAINED|RESOLVED|CLOSED|FALSE_POSITIVE)$",
    )
    severity: Optional[str] = Field(default=None, pattern=r"^(INFORMATIONAL|LOW|MEDIUM|HIGH|CRITICAL)$")
    assigned_to_id: Optional[int] = None
    resolution_reason: Optional[str] = Field(default=None, max_length=255)
    version: Optional[int] = None


class IncidentNoteRequest(BaseModel):
    note: str = Field(min_length=2, max_length=2000)


class IncidentCloseRequest(BaseModel):
    resolution_summary: str = Field(min_length=3, max_length=2000)


# --- Alerts ---
class AlertUpdateRequestExtended(BaseModel):
    status: Optional[str] = Field(
        default=None,
        pattern=r"^(NEW|OPEN|ACKNOWLEDGED|INVESTIGATING|RESOLVED|FALSE_POSITIVE)$",
    )
    assigned_to_id: Optional[int] = None
    resolution_notes: Optional[str] = Field(default=None, max_length=2000)
