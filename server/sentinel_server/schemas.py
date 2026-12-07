"""Pydantic v2 request and response schemas for the Sentinel REST API."""

from datetime import datetime
from typing import Any, Dict, List, Literal, Optional
from pydantic import BaseModel, ConfigDict, EmailStr, Field


RoleType = Literal["owner", "admin", "analyst"]
SeverityType = Literal["low", "medium", "high", "critical"]
RiskLevelType = Literal["Low", "Medium", "High"]
IncidentStatusType = Literal["open", "acknowledged", "resolved"]
AgentStatusType = Literal["online", "offline", "alert"]


# --- Auth & Organizations ---

class SignupRequest(BaseModel):
    email: EmailStr
    full_name: str = Field(min_length=2, max_length=120)
    password: str = Field(min_length=8, max_length=128)
    organization_name: str = Field(min_length=2, max_length=120)


class LoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)


class OrganizationSummary(BaseModel):
    id: str
    name: str
    slug: str
    role: RoleType
    created_at: datetime


class UserProfile(BaseModel):
    id: str
    email: EmailStr
    full_name: str
    organizations: List[OrganizationSummary]


class AuthResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserProfile


class CreateOrganizationRequest(BaseModel):
    name: str = Field(min_length=2, max_length=120)


class TeamMemberOut(BaseModel):
    user_id: str
    email: EmailStr
    full_name: str
    role: RoleType
    joined_at: datetime


class InviteMemberRequest(BaseModel):
    email: EmailStr
    full_name: Optional[str] = Field(default=None, max_length=120)
    password: Optional[str] = Field(default=None, min_length=8, max_length=128)
    role: RoleType = "analyst"


class UpdateMemberRoleRequest(BaseModel):
    role: RoleType


# --- Enrollment Keys & Agents ---

class CreateEnrollmentKeyRequest(BaseModel):
    label: str = Field(min_length=2, max_length=120)
    expires_in_days: Optional[int] = Field(default=30, ge=1, le=365)


class EnrollmentKeyOut(BaseModel):
    id: str
    label: str
    key_prefix: str
    revoked: bool
    used_count: int
    expires_at: Optional[datetime]
    created_at: datetime


class EnrollmentKeyCreated(EnrollmentKeyOut):
    raw_key: str


class AgentEnrollRequest(BaseModel):
    enrollment_key: str = Field(min_length=8, max_length=256)
    hostname: str = Field(min_length=1, max_length=255)
    os: str = Field(min_length=1, max_length=120)
    agent_version: str = Field(default="1.0.0", max_length=32)
    watched_path: str = Field(default="/sandbox", max_length=512)


class AgentEnrollResponse(BaseModel):
    agent_id: str
    organization_id: str
    organization_name: str
    hostname: str
    api_key: str


class AgentHeartbeatRequest(BaseModel):
    model_config = ConfigDict(protected_namespaces=())

    status: Literal["online", "alert"] = "online"
    os: Optional[str] = Field(default=None, max_length=120)
    agent_version: Optional[str] = Field(default=None, max_length=32)
    model_version: Optional[str] = Field(default=None, max_length=32)
    watched_path: Optional[str] = Field(default=None, max_length=512)


class AgentOut(BaseModel):
    model_config = ConfigDict(protected_namespaces=())

    id: str
    organization_id: str
    hostname: str
    os: str
    agent_version: str
    model_version: str = "unloaded"
    watched_path: str
    api_key_prefix: str
    status: AgentStatusType
    last_heartbeat_at: datetime
    created_at: datetime
    open_incidents: int = 0


# --- Remote Agent Commands (One-Click Process Stop) ---

class AgentCommandOut(BaseModel):
    id: str
    incident_id: Optional[str]
    command_type: str
    target_pid: int
    target_process_name: Optional[str]
    status: str
    result_message: str
    created_at: datetime
    executed_at: Optional[datetime]


class CommandAckRequest(BaseModel):
    success: bool
    result_message: str = Field(min_length=1, max_length=500)


class StopProcessRequest(BaseModel):
    pid: Optional[int] = Field(default=None, ge=1)


# --- Telemetry & Incidents ---

class TelemetryIngestRequest(BaseModel):
    model_config = ConfigDict(protected_namespaces=())

    recorded_at: Optional[datetime] = None
    attack_started_at: Optional[datetime] = None
    events_per_sec: float = Field(ge=0.0)
    renames_per_sec: float = Field(ge=0.0)
    avg_entropy: float = Field(ge=0.0, le=8.0)
    new_file_rate: float = Field(ge=0.0)
    extension_change_rate: float = Field(ge=0.0)
    ransom_note_count: int = Field(default=0, ge=0)
    ransom_note_files: List[str] = Field(default_factory=list)
    ransom_note_folders: List[str] = Field(default_factory=list)
    total_events: int = Field(ge=0)
    process_name: Optional[str] = Field(default=None, max_length=120)
    process_pid: Optional[int] = Field(default=None, ge=0)
    detected_processes: List[Dict[str, Any]] = Field(default_factory=list)
    is_ransomware: bool = False
    severity: Literal["none", "low", "medium", "high", "critical"] = "none"
    risk_level: RiskLevelType = "Low"
    detection_layer: Literal["none", "rule", "ml", "both"] = "none"
    rule_reasons: List[str] = Field(default_factory=list)
    ml_probability: float = Field(default=0.0, ge=0.0, le=1.0)
    risk_score: int = Field(default=0, ge=0, le=100)
    model_version: str = Field(default="v1.0.0", max_length=32)
    affected_files: List[str] = Field(default_factory=list)
    response_actions: Optional[Dict[str, Any]] = None


class TelemetryIngestResponse(BaseModel):
    accepted: bool
    incident_id: Optional[str] = None
    mtta_seconds: Optional[float] = None


class TelemetrySampleOut(BaseModel):
    id: str
    agent_id: str
    hostname: str
    recorded_at: datetime
    events_per_sec: float
    renames_per_sec: float
    avg_entropy: float
    new_file_rate: float
    extension_change_rate: float
    ransom_note_count: int
    process_name: Optional[str] = None
    process_pid: Optional[int] = None
    ml_probability: float
    risk_score: int
    risk_level: RiskLevelType
    is_ransomware: bool


class IncidentOut(BaseModel):
    model_config = ConfigDict(protected_namespaces=())

    id: str
    organization_id: str
    agent_id: str
    hostname: str
    title: str
    severity: SeverityType
    risk_level: RiskLevelType
    status: IncidentStatusType
    detection_layer: Literal["rule", "ml", "both"]
    rule_reasons: List[str]
    ml_probability: float
    risk_score: int
    model_version: str
    process_name: Optional[str]
    process_pid: Optional[int]
    detected_processes: List[Dict[str, Any]]
    features: Dict[str, Any]
    affected_files: List[str]
    response_actions: Dict[str, Any]
    attack_started_at: Optional[datetime]
    detected_at: datetime
    mtta_seconds: float
    resolved_at: Optional[datetime]


class UpdateIncidentStatusRequest(BaseModel):
    status: IncidentStatusType


# --- Stats ---

class TimelineBucket(BaseModel):
    bucket: str
    count: int
    critical_count: int


class MachineIncidentCount(BaseModel):
    agent_id: str
    hostname: str
    incident_count: int
    last_incident_at: datetime


class LayerBreakdown(BaseModel):
    rule: int
    ml: int
    both: int


class StatsOverview(BaseModel):
    total_agents: int
    online_agents: int
    offline_agents: int
    alert_agents: int
    total_incidents: int
    open_incidents: int
    critical_incidents: int
    mean_time_to_alert_seconds: float
    fleet_risk_score: int
    fleet_risk_level: RiskLevelType
    incidents_over_time: List[TimelineBucket]
    top_affected_machines: List[MachineIncidentCount]
    layer_breakdown: LayerBreakdown


# --- Notifications ---

class NotificationSettingOut(BaseModel):
    email_enabled: bool
    email_recipients: List[str]
    telegram_enabled: bool
    telegram_chat_id: str
    has_bot_token_override: bool
    min_severity: SeverityType
    smtp_server_configured: bool
    telegram_server_configured: bool


class UpdateNotificationSettingRequest(BaseModel):
    email_enabled: bool
    email_recipients: List[EmailStr] = Field(default_factory=list)
    telegram_enabled: bool
    telegram_chat_id: str = Field(default="", max_length=120)
    telegram_bot_token_override: Optional[str] = Field(default=None, max_length=255)
    min_severity: SeverityType = "medium"


class AlertDeliveryLogOut(BaseModel):
    id: str
    incident_id: Optional[str]
    channel: str
    recipient: str
    status: str
    detail: str
    created_at: datetime


# --- Models ---

class ModelMetadataOut(BaseModel):
    version: str
    algorithm: str
    accuracy: float
    precision: float
    recall: float
    f1: float
    confusion_matrix: List[List[int]] = Field(default_factory=lambda: [[0, 0], [0, 0]])
    cv_folds: int = 5
    cv_metrics: Dict[str, Dict[str, float]] = Field(default_factory=dict)
    train_samples: int = 0
    test_samples: int = 0
    features: List[str]
    feature_importances: Dict[str, float]
    trained_at: str
