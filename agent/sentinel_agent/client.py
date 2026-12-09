"""Lightweight stdlib HTTP client helper with local model fallback."""

from dataclasses import asdict
from datetime import datetime, timezone
import json
import logging
from pathlib import Path
import platform
import shutil
import socket
from typing import Any, Dict, List, Optional, Tuple
from urllib import error as urlerror
from urllib import request as urlrequest

from sentinel_agent import __version__
from sentinel_agent.config import AgentSettings
from sentinel_agent.detector import DetectionResult
from sentinel_agent.responder import ResponseReport

logger = logging.getLogger(__name__)


class SentinelServerClient:
    """Handles optional server sync and local model.pkl fallback without extra dependencies."""

    def __init__(self, settings: AgentSettings) -> None:
        self.settings = settings
        self.base_url = settings.server_url.rstrip("/")
        self.api_key = settings.agent_api_key
        self.agent_id = ""
        self._load_state()

    def _load_state(self) -> None:
        if self.settings.state_file.exists():
            try:
                data = json.loads(self.settings.state_file.read_text(encoding="utf-8"))
                if not self.api_key:
                    self.api_key = data.get("api_key", "")
                self.agent_id = data.get("agent_id", "")
            except Exception as exc:
                logger.warning("Failed to read agent state file: %s", exc)

    def _save_state(self, agent_id: str, api_key: str) -> None:
        self.agent_id = agent_id
        self.api_key = api_key
        self.settings.state_file.parent.mkdir(parents=True, exist_ok=True)
        self.settings.state_file.write_text(
            json.dumps({"agent_id": agent_id, "api_key": api_key, "server_url": self.base_url}, indent=2),
            encoding="utf-8",
        )

    def _headers(self) -> Dict[str, str]:
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["X-Agent-API-Key"] = self.api_key
        return headers

    def _request(
        self, method: str, path: str, payload: Optional[Dict[str, Any]] = None, timeout: float = 4.0
    ) -> Tuple[int, bytes]:
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        req = urlrequest.Request(
            f"{self.base_url}{path}",
            data=data,
            headers=self._headers(),
            method=method,
        )
        with urlrequest.urlopen(req, timeout=timeout) as resp:
            return int(resp.status), resp.read()

    def sync_model(self, target_path: Optional[Path] = None) -> bool:
        """Download model.pkl from local server if reachable, or fall back to local models/."""
        dest = target_path or self.settings.model_path
        try:
            status_code, body = self._request("GET", "/models/model.pkl", timeout=2.5)
            if status_code == 200 and body:
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(body)
                logger.info("Downloaded ML model (%d bytes) to %s", len(body), dest)
                return True
        except (urlerror.URLError, urlerror.HTTPError, TimeoutError, OSError, ValueError) as exc:
            logger.warning("Could not sync ML model from server (%s); checking local model fallback", exc)

        repo_root = Path(__file__).resolve().parents[2]
        local_candidates = [
            dest,
            Path("models/model.pkl"),
            Path("../models/model.pkl"),
            repo_root / ".sentinel" / "models" / "model.pkl",
            repo_root / "models" / "model.pkl",
        ]
        for candidate in local_candidates:
            if candidate.is_file():
                dest.parent.mkdir(parents=True, exist_ok=True)
                if candidate.resolve() != dest.resolve():
                    shutil.copy2(candidate, dest)
                logger.info("using local model from %s", candidate.resolve())
                return True

        return False

    def send_heartbeat(self, status: str = "online", model_version: str = "unloaded") -> bool:
        return True

    def poll_commands(self) -> List[Dict[str, Any]]:
        return []

    def ack_command(self, command_id: str, success: bool, message: str) -> bool:
        return True

    def send_telemetry(
        self,
        result: DetectionResult,
        response_report: Optional[ResponseReport] = None,
    ) -> Optional[Dict[str, Any]]:
        if result.features is None:
            return None
        return asdict(response_report) if response_report else {}

    def close(self) -> None:
        return None
