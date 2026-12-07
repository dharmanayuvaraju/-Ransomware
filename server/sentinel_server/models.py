"""Multi-tenant SQLAlchemy ORM models for Sentinel."""

from datetime import datetime, timezone
import uuid

from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import relationship

from sentinel_server.database import Base


def _uuid() -> str:
    return str(uuid.uuid4())


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Organization(Base):
    """Tenant organization isolating users, agents, incidents, and alert settings."""

    __tablename__ = "organizations"

    id = Column(String(36), primary_key=True, default=_uuid)
    name = Column(String(120), nullable=False)
    slug = Column(String(120), nullable=False, unique=True, index=True)
    created_at = Column(DateTime(timezone=True), default=_utcnow, nullable=False)

    memberships = relationship("OrganizationMembership", back_populates="organization", cascade="all, delete-orphan")
    agents = relationship("Agent", back_populates="organization", cascade="all, delete-orphan")
    incidents = relationship("Incident", back_populates="organization", cascade="all, delete-orphan")
    enrollment_keys = relationship("EnrollmentKey", back_populates="organization", cascade="all, delete-orphan")
    notification_setting = relationship(
        "NotificationSetting", back_populates="organization", uselist=False, cascade="all, delete-orphan"
    )


class User(Base):
    """Authenticated platform user."""

    __tablename__ = "users"

    id = Column(String(36), primary_key=True, default=_uuid)
    email = Column(String(255), nullable=False, unique=True, index=True)
    full_name = Column(String(120), nullable=False)
    password_hash = Column(String(255), nullable=False)
    is_active = Column(Boolean, default=True, nullable=False)
    created_at = Column(DateTime(timezone=True), default=_utcnow, nullable=False)

    memberships = relationship("OrganizationMembership", back_populates="user", cascade="all, delete-orphan")


class OrganizationMembership(Base):
    """Associates a user with an organization and a tenant-scoped role."""

    __tablename__ = "organization_memberships"
    __table_args__ = (UniqueConstraint("organization_id", "user_id", name="uq_org_user"),)

    id = Column(String(36), primary_key=True, default=_uuid)
    organization_id = Column(String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    user_id = Column(String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    role = Column(String(24), nullable=False, default="analyst")  # owner | admin | analyst
    created_at = Column(DateTime(timezone=True), default=_utcnow, nullable=False)

    organization = relationship("Organization", back_populates="memberships")
    user = relationship("User", back_populates="memberships")


class EnrollmentKey(Base):
    """Organization-scoped token used by endpoint installers to register machines."""

    __tablename__ = "enrollment_keys"

    id = Column(String(36), primary_key=True, default=_uuid)
    organization_id = Column(String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    label = Column(String(120), nullable=False)
    key_prefix = Column(String(24), nullable=False)
    key_hash = Column(String(64), nullable=False, unique=True, index=True)
    created_by_user_id = Column(String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    revoked = Column(Boolean, default=False, nullable=False)
    used_count = Column(Integer, default=0, nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=_utcnow, nullable=False)

    organization = relationship("Organization", back_populates="enrollment_keys")


class Agent(Base):
    """Protected endpoint running the Sentinel Endpoint Agent."""

    __tablename__ = "agents"

    id = Column(String(36), primary_key=True, default=_uuid)
    organization_id = Column(String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    hostname = Column(String(255), nullable=False, index=True)
    os = Column(String(120), nullable=False)
    agent_version = Column(String(32), nullable=False, default="1.0.0")
    model_version = Column(String(32), nullable=False, default="unloaded")
    watched_path = Column(String(512), nullable=False, default="/sandbox")
    api_key_prefix = Column(String(24), nullable=False)
    api_key_hash = Column(String(64), nullable=False, unique=True, index=True)
    status = Column(String(24), nullable=False, default="online")  # online | offline | alert
    last_heartbeat_at = Column(DateTime(timezone=True), default=_utcnow, nullable=False)
    created_at = Column(DateTime(timezone=True), default=_utcnow, nullable=False)

    organization = relationship("Organization", back_populates="agents")
    incidents = relationship("Incident", back_populates="agent", cascade="all, delete-orphan")


class TelemetrySample(Base):
    """Time-series behavioural telemetry windows streamed from agents."""

    __tablename__ = "telemetry_samples"

    id = Column(String(36), primary_key=True, default=_uuid)
    organization_id = Column(String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    agent_id = Column(String(36), ForeignKey("agents.id", ondelete="CASCADE"), nullable=False, index=True)
    recorded_at = Column(DateTime(timezone=True), default=_utcnow, nullable=False, index=True)
    events_per_sec = Column(Float, nullable=False)
    renames_per_sec = Column(Float, nullable=False)
    avg_entropy = Column(Float, nullable=False)
    new_file_rate = Column(Float, nullable=False)
    extension_change_rate = Column(Float, nullable=False)
    ransom_note_count = Column(Integer, nullable=False, default=0)
    process_name = Column(String(120), nullable=True)
    process_pid = Column(Integer, nullable=True)
    ml_probability = Column(Float, nullable=False, default=0.0)
    risk_score = Column(Integer, nullable=False, default=0)
    risk_level = Column(String(16), nullable=False, default="Low")  # Low | Medium | High
    is_ransomware = Column(Boolean, nullable=False, default=False)


class Incident(Base):
    """Confirmed ransomware detection incident with forensic details, process attribution, and MTTA."""

    __tablename__ = "incidents"

    id = Column(String(36), primary_key=True, default=_uuid)
    organization_id = Column(String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    agent_id = Column(String(36), ForeignKey("agents.id", ondelete="CASCADE"), nullable=False, index=True)
    title = Column(String(255), nullable=False)
    severity = Column(String(24), nullable=False, index=True)  # low | medium | high | critical
    risk_level = Column(String(16), nullable=False, default="High", index=True)  # Low | Medium | High
    status = Column(String(24), nullable=False, default="open", index=True)  # open | acknowledged | resolved
    detection_layer = Column(String(24), nullable=False)  # rule | ml | both
    rule_reasons_json = Column(Text, nullable=False, default="[]")
    ml_probability = Column(Float, nullable=False, default=0.0)
    risk_score = Column(Integer, nullable=False, default=0)
    model_version = Column(String(32), nullable=False, default="v1.0.0")
    process_name = Column(String(120), nullable=True)
    process_pid = Column(Integer, nullable=True)
    detected_processes_json = Column(Text, nullable=False, default="[]")
    features_json = Column(Text, nullable=False, default="{}")
    affected_files_json = Column(Text, nullable=False, default="[]")
    response_actions_json = Column(Text, nullable=False, default="{}")
    attack_started_at = Column(DateTime(timezone=True), nullable=True)
    detected_at = Column(DateTime(timezone=True), default=_utcnow, nullable=False, index=True)
    mtta_seconds = Column(Float, nullable=False, default=0.0)
    acknowledged_by_user_id = Column(String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    resolved_at = Column(DateTime(timezone=True), nullable=True)

    organization = relationship("Organization", back_populates="incidents")
    agent = relationship("Agent", back_populates="incidents")


class AgentCommand(Base):
    """Remote containment commands dispatched from the SOC dashboard to an endpoint agent."""

    __tablename__ = "agent_commands"

    id = Column(String(36), primary_key=True, default=_uuid)
    organization_id = Column(String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    agent_id = Column(String(36), ForeignKey("agents.id", ondelete="CASCADE"), nullable=False, index=True)
    incident_id = Column(String(36), ForeignKey("incidents.id", ondelete="SET NULL"), nullable=True, index=True)
    command_type = Column(String(32), nullable=False, default="stop_process")
    target_pid = Column(Integer, nullable=False)
    target_process_name = Column(String(120), nullable=True)
    status = Column(String(24), nullable=False, default="pending", index=True)  # pending | executed | failed
    result_message = Column(Text, nullable=False, default="")
    requested_by_user_id = Column(String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at = Column(DateTime(timezone=True), default=_utcnow, nullable=False)
    executed_at = Column(DateTime(timezone=True), nullable=True)


class NotificationSetting(Base):
    """Per-organization alerting configuration for Email (SMTP) and Telegram."""

    __tablename__ = "notification_settings"

    id = Column(String(36), primary_key=True, default=_uuid)
    organization_id = Column(String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, unique=True)
    email_enabled = Column(Boolean, default=True, nullable=False)
    email_recipients_json = Column(Text, default="[]", nullable=False)
    telegram_enabled = Column(Boolean, default=False, nullable=False)
    telegram_chat_id = Column(String(120), default="", nullable=False)
    telegram_bot_token_override = Column(String(255), default="", nullable=False)
    min_severity = Column(String(24), default="medium", nullable=False)
    updated_at = Column(DateTime(timezone=True), default=_utcnow, onupdate=_utcnow, nullable=False)

    organization = relationship("Organization", back_populates="notification_setting")


class AlertDeliveryLog(Base):
    """Audit log of outbound email & Telegram alert dispatch attempts."""

    __tablename__ = "alert_delivery_logs"

    id = Column(String(36), primary_key=True, default=_uuid)
    organization_id = Column(String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    incident_id = Column(String(36), ForeignKey("incidents.id", ondelete="SET NULL"), nullable=True)
    channel = Column(String(24), nullable=False)  # email | telegram
    recipient = Column(String(255), nullable=False)
    status = Column(String(24), nullable=False)  # sent | skipped | failed
    detail = Column(Text, nullable=False, default="")
    created_at = Column(DateTime(timezone=True), default=_utcnow, nullable=False)
