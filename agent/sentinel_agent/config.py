"""Typed configuration for the Sentinel Endpoint Monitor (stdlib only)."""

from dataclasses import dataclass, field
import os
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[2]


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def _env_float(name: str, default: float) -> float:
    raw = os.getenv(name)
    if raw is None:
        return default
    try:
        return float(raw)
    except ValueError:
        return default


def _env_path(name: str, default: Path) -> Path:
    raw = os.getenv(name)
    return Path(raw) if raw else default


@dataclass
class AgentSettings:
    """Runtime settings for the endpoint monitoring agent."""

    server_url: str = field(default_factory=lambda: os.getenv("SENTINEL_SERVER_URL", "http://localhost:5000"))
    agent_api_key: str = field(default_factory=lambda: os.getenv("SENTINEL_AGENT_API_KEY", ""))
    state_file: Path = field(
        default_factory=lambda: _env_path(
            "SENTINEL_STATE_FILE", _REPO_ROOT / "agent" / ".sentinel" / "agent_state.json"
        )
    )
    watch_path: Path = field(
        default_factory=lambda: _env_path("SENTINEL_WATCH_PATH", _REPO_ROOT / "sandbox")
    )
    backup_path: Path = field(
        default_factory=lambda: _env_path("SENTINEL_BACKUP_PATH", _REPO_ROOT / ".sentinel_backup")
    )
    sandbox_root: Path = field(
        default_factory=lambda: _env_path("SENTINEL_SANDBOX_ROOT", _REPO_ROOT / "sandbox")
    )
    model_path: Path = field(
        default_factory=lambda: _env_path(
            "SENTINEL_MODEL_PATH", _REPO_ROOT / "agent" / ".sentinel" / "model.pkl"
        )
    )
    events_db_path: Path = field(
        default_factory=lambda: _env_path(
            "SENTINEL_EVENTS_DB_PATH", _REPO_ROOT / "agent" / ".sentinel" / "events.db"
        )
    )
    enable_popup: bool = field(default_factory=lambda: _env_bool("SENTINEL_ENABLE_POPUP", True))
    window_seconds: float = field(default_factory=lambda: _env_float("SENTINEL_WINDOW_SECONDS", 5.0))
    heartbeat_seconds: float = field(default_factory=lambda: _env_float("SENTINEL_HEARTBEAT_SECONDS", 10.0))
    telemetry_interval_seconds: float = field(
        default_factory=lambda: _env_float("SENTINEL_TELEMETRY_INTERVAL_SECONDS", 1.0)
    )
    alert_cooldown_seconds: float = field(default_factory=lambda: _env_float("SENTINEL_ALERT_COOLDOWN_SECONDS", 8.0))

    # Layer 1 deterministic detection thresholds
    rule_rename_threshold: float = field(default_factory=lambda: _env_float("SENTINEL_RULE_RENAME_THRESHOLD", 2.5))
    rule_entropy_threshold: float = field(default_factory=lambda: _env_float("SENTINEL_RULE_ENTROPY_THRESHOLD", 6.8))
    rule_ext_change_threshold: float = field(default_factory=lambda: _env_float("SENTINEL_RULE_EXT_CHANGE_THRESHOLD", 2.0))
    rule_events_threshold: float = field(default_factory=lambda: _env_float("SENTINEL_RULE_EVENTS_THRESHOLD", 8.0))

    # Layer 2 ML probability threshold
    ml_threshold: float = field(default_factory=lambda: _env_float("SENTINEL_ML_THRESHOLD", 0.65))

    # Local automated response toggle
    response_enabled: bool = field(default_factory=lambda: _env_bool("SENTINEL_RESPONSE_ENABLED", True))
