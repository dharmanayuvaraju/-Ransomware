"""Centralized runtime configuration for the Sentinel Flask platform."""

from dataclasses import dataclass, field
import os
from pathlib import Path
from typing import Optional


def load_dotenv_file(env_path: Path) -> None:
    """Populate os.environ from a .env file without overriding active variables."""
    if not env_path.is_file():
        return
    try:
        for raw in env_path.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, val = line.split("=", 1)
            key = key.strip()
            val = val.strip().strip('"').strip("'")
            if key and key not in os.environ:
                os.environ[key] = val
    except OSError:
        pass


@dataclass
class SentinelConfig:
    """Typed application settings replacing scattered globals."""

    repo_root: Path
    agent_dir: Path
    models_dir: Path
    sandbox_dir: Path
    backup_dir: Path
    snapshot_dir: Path
    events_db_path: Path
    host: str = "127.0.0.1"
    port: int = 5000
    snapshot_interval_seconds: float = 30.0
    telemetry_interval_seconds: float = 1.5
    incident_group_window_seconds: float = 60.0
    rule_rename_threshold: float = 2.5
    rule_entropy_threshold: float = 6.8
    rule_ext_change_threshold: float = 2.0
    rule_events_threshold: float = 8.0
    ml_threshold: float = 0.65
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_username: str = ""
    smtp_password: str = ""
    smtp_from: str = "Sentinel Alerts <alerts@localhost>"
    smtp_to: str = ""
    llm_api_key: str = ""
    llm_base_url: str = "https://api.openai.com/v1"
    llm_model: str = "gpt-4o-mini"

    @classmethod
    def from_env(cls, repo_root: Optional[Path] = None) -> "SentinelConfig":
        root = (repo_root or Path(__file__).resolve().parent).resolve()
        load_dotenv_file(root / ".env")
        backup_root = Path(os.getenv("SENTINEL_BACKUP_PATH", str(root / ".sentinel_backup")))
        if not backup_root.is_absolute():
            backup_root = (root / backup_root).resolve()

        sandbox_dir = Path(os.getenv("SENTINEL_WATCH_PATH", str(root / "sandbox")))
        if not sandbox_dir.is_absolute():
            sandbox_dir = (root / sandbox_dir).resolve()

        models_dir = Path(os.getenv("SENTINEL_MODELS_DIR", str(root / "models")))
        if not models_dir.is_absolute():
            models_dir = (root / models_dir).resolve()

        events_db = Path(
            os.getenv("SENTINEL_EVENTS_DB_PATH", str(root / "agent" / ".sentinel" / "events.db"))
        )
        if not events_db.is_absolute():
            events_db = (root / events_db).resolve()

        try:
            port = int(os.getenv("SENTINEL_PORT", "5000"))
        except ValueError:
            port = 5000

        try:
            smtp_port = int(os.getenv("SENTINEL_SMTP_PORT", "587"))
        except ValueError:
            smtp_port = 587

        return cls(
            repo_root=root,
            agent_dir=root / "agent",
            models_dir=models_dir,
            sandbox_dir=sandbox_dir,
            backup_dir=backup_root,
            snapshot_dir=backup_root / "snapshot",
            events_db_path=events_db,
            host=os.getenv("SENTINEL_HOST", "127.0.0.1"),
            port=port,
            smtp_host=os.getenv("SENTINEL_SMTP_HOST", "").strip(),
            smtp_port=smtp_port,
            smtp_username=os.getenv("SENTINEL_SMTP_USERNAME", "").strip(),
            smtp_password=os.getenv("SENTINEL_SMTP_PASSWORD", "").strip(),
            smtp_from=os.getenv("SENTINEL_SMTP_FROM", "Sentinel Alerts <alerts@localhost>").strip(),
            smtp_to=os.getenv("SENTINEL_SMTP_TO", "").strip(),
            llm_api_key=os.getenv("SENTINEL_LLM_API_KEY", "").strip(),
            llm_base_url=os.getenv("SENTINEL_LLM_BASE_URL", "https://api.openai.com/v1").strip().rstrip("/"),
            llm_model=os.getenv("SENTINEL_LLM_MODEL", "gpt-4o-mini").strip(),
        )


def score_to_risk_level(score: int) -> str:
    """Canonical 3-tier scale: Low (<35), Medium (35-69), High (70+)."""
    if score >= 70:
        return "High"
    if score >= 35:
        return "Medium"
    return "Low"
