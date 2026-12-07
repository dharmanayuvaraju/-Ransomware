"""Typed configuration for the Sentinel Cloud Server."""

from functools import lru_cache
import logging
from pathlib import Path
import secrets
from typing import List

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

logger = logging.getLogger(__name__)


def _load_or_create_dev_jwt_secret() -> str:
    """Provide an ephemeral/persisted random secret in local dev without hardcoding secrets."""
    key_file = Path(".sentinel/dev_jwt.key")
    if key_file.exists():
        val = key_file.read_text(encoding="utf-8").strip()
        if len(val) >= 32:
            return val
    key_file.parent.mkdir(parents=True, exist_ok=True)
    val = secrets.token_urlsafe(48)
    key_file.write_text(val, encoding="utf-8")
    return val


class ServerSettings(BaseSettings):
    """Application settings loaded from environment variables."""

    model_config = SettingsConfigDict(
        env_prefix="SENTINEL_",
        env_file=".env",
        extra="ignore",
        protected_namespaces=(),
    )

    env: str = Field(default="development")
    log_level: str = Field(default="INFO")
    host: str = Field(default="0.0.0.0")
    port: int = Field(default=8000)
    cors_origins: str = Field(default="http://localhost:5173,http://localhost:8000")

    jwt_secret: str = Field(default="")
    jwt_algorithm: str = Field(default="HS256")
    jwt_expire_minutes: int = Field(default=720, ge=15)

    database_url: str = Field(default="sqlite:///./sentinel.db")

    # Rate limits
    rate_limit_requests: int = Field(default=120, ge=10)
    rate_limit_window_seconds: int = Field(default=60, ge=5)
    auth_rate_limit_requests: int = Field(default=25, ge=5)
    auth_rate_limit_window_seconds: int = Field(default=60, ge=5)

    # Model artifacts
    model_dir: Path = Field(default=Path("./models"))
    model_version: str = Field(default="v1.0.0")

    # Offline/heartbeat threshold
    agent_offline_seconds: int = Field(default=45, ge=10)

    # Email SMTP
    smtp_enabled: bool = Field(default=False)
    smtp_host: str = Field(default="")
    smtp_port: int = Field(default=587)
    smtp_username: str = Field(default="")
    smtp_password: str = Field(default="")
    smtp_from: str = Field(default="Sentinel Alerts <alerts@sentinel.local>")
    smtp_use_tls: bool = Field(default=True)

    # Telegram
    telegram_enabled: bool = Field(default=False)
    telegram_bot_token: str = Field(default="")

    # Dashboard static directory (when served by FastAPI in Docker/prod)
    static_dir: Path = Field(default=Path("./dashboard_dist"))

    # Demo seeding
    seed_demo: bool = Field(default=True)
    demo_org_name: str = Field(default="Acme Security Corp")
    demo_owner_email: str = Field(default="owner@acme.sec")
    demo_owner_password: str = Field(default="")
    demo_admin_email: str = Field(default="admin@acme.sec")
    demo_admin_password: str = Field(default="")
    demo_analyst_email: str = Field(default="analyst@acme.sec")
    demo_analyst_password: str = Field(default="")
    demo_enrollment_key: str = Field(default="")
    demo_agent_api_key: str = Field(default="")

    @field_validator("jwt_secret", mode="after")
    @classmethod
    def ensure_jwt_secret(cls, value: str, info) -> str:
        env_val = info.data.get("env", "development")
        if value and len(value) >= 16:
            return value
        if env_val == "production":
            raise ValueError("SENTINEL_JWT_SECRET must be set (>= 16 chars) in production.")
        logger.warning("SENTINEL_JWT_SECRET not set; using locally generated development key.")
        return _load_or_create_dev_jwt_secret()

    @property
    def cors_origin_list(self) -> List[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]


@lru_cache(maxsize=1)
def get_settings() -> ServerSettings:
    """Return cached ServerSettings instance."""
    return ServerSettings()
