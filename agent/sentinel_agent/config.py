"""Typed configuration for the Sentinel Endpoint Agent."""

from pathlib import Path
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

_REPO_ROOT = Path(__file__).resolve().parents[2]


class AgentSettings(BaseSettings):
    """Runtime settings for the endpoint monitoring agent."""

    model_config = SettingsConfigDict(
        env_prefix="SENTINEL_",
        env_file=".env",
        extra="ignore",
        protected_namespaces=(),
    )

    server_url: str = Field(
        default="http://localhost:8000",
        description="Base URL of the Sentinel Cloud Server.",
    )
    agent_api_key: str = Field(
        default="",
        description="Agent API key issued upon enrollment.",
    )
    state_file: Path = Field(
        default=_REPO_ROOT / "agent" / ".sentinel" / "agent_state.json",
        description="Local state file persisting agent_id and API key.",
    )
    watch_path: Path = Field(
        default=_REPO_ROOT / "sandbox",
        description="Protected directory monitored by the agent.",
    )
    backup_path: Path = Field(
        default=_REPO_ROOT / ".sentinel_backup",
        description="Local backup directory for untouched files during containment.",
    )
    sandbox_root: Path = Field(
        default=_REPO_ROOT / "sandbox",
        description="Hard-coded sandbox boundary for the safe ransomware simulator.",
    )
    model_path: Path = Field(
        default=_REPO_ROOT / "agent" / ".sentinel" / "model.pkl",
        description="Local path where the Random Forest model artifact is stored.",
    )
    events_db_path: Path = Field(
        default=_REPO_ROOT / "agent" / ".sentinel" / "events.db",
        description="Local SQLite database persisting all endpoint detections and actions.",
    )
    enable_popup: bool = Field(
        default=True,
        description="Show local Tkinter popup on High risk alerts when a display is available.",
    )
    window_seconds: float = Field(default=5.0, ge=1.0, le=60.0)
    heartbeat_seconds: float = Field(default=10.0, ge=2.0, le=300.0)
    telemetry_interval_seconds: float = Field(default=1.0, ge=0.25, le=10.0)
    alert_cooldown_seconds: float = Field(default=8.0, ge=1.0, le=120.0)

    # Layer 1 deterministic detection thresholds
    rule_rename_threshold: float = Field(default=2.5, ge=0.2)
    rule_entropy_threshold: float = Field(default=6.8, ge=4.0, le=8.0)
    rule_ext_change_threshold: float = Field(default=2.0, ge=0.2)
    rule_events_threshold: float = Field(default=8.0, ge=1.0)

    # Layer 2 ML probability threshold
    ml_threshold: float = Field(default=0.65, ge=0.1, le=0.99)

    # Local automated response toggle
    response_enabled: bool = Field(default=True)
