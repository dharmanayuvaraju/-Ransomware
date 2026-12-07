"""REST API client for communicating with the Sentinel Cloud Server."""

from dataclasses import asdict
from datetime import datetime, timezone
import json
import logging
from pathlib import Path
import platform
import socket
from typing import Any, Dict, List, Optional

import httpx

from sentinel_agent import __version__
from sentinel_agent.config import AgentSettings
from sentinel_agent.detector import DetectionResult
from sentinel_agent.responder import ResponseReport

logger = logging.getLogger(__name__)


class SentinelServerClient:
    """Handles enrollment, model sync, heartbeats, command polling, and telemetry streaming."""

    def __init__(self, settings: AgentSettings) -> None:
        self.settings = settings
        self.base_url = settings.server_url.rstrip("/")
        self.api_key = settings.agent_api_key
        self.agent_id = ""
        self._load_state()
        self._client = httpx.Client(base_url=self.base_url, timeout=10.0)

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
        if not self.api_key:
            return {}
        return {"X-Agent-API-Key": self.api_key}

    def enroll(self, enrollment_key: str, hostname: Optional[str] = None) -> Dict[str, Any]:
        """Register this machine with an organization enrollment key and store its API key."""
        payload = {
            "enrollment_key": enrollment_key,
            "hostname": hostname or socket.gethostname(),
            "os": f"{platform.system()} {platform.release()}",
            "agent_version": __version__,
            "watched_path": str(self.settings.watch_path.resolve()),
        }
        resp = self._client.post("/api/v1/agents/enroll", json=payload)
        resp.raise_for_status()
        data = resp.json()
        self._save_state(data["agent_id"], data["api_key"])
        logger.info("Enrolled agent %s (%s)", data["agent_id"], payload["hostname"])
        return data

    def sync_model(self, target_path: Optional[Path] = None) -> bool:
        """Check latest server model version and download ``model.pkl``, falling back locally."""
        import shutil

        dest = target_path or self.settings.model_path
        try:
            meta_resp = self._client.get("/api/v1/models/latest", headers=self._headers())
            if meta_resp.status_code == 200:
                meta = meta_resp.json()
                version = meta["version"]
                dl_resp = self._client.get(f"/api/v1/models/{version}/download", headers=self._headers())
                if dl_resp.status_code == 200:
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    dest.write_bytes(dl_resp.content)
                    logger.info("Downloaded ML model %s (%d bytes) to %s", version, len(dl_resp.content), dest)
                    return True
            else:
                logger.warning("Model endpoint returned HTTP %s; checking local model fallback", meta_resp.status_code)
        except httpx.HTTPError as exc:
            logger.warning("Could not sync ML model from server (%s); checking local model fallback", exc)

        repo_root = Path(__file__).resolve().parents[2]
        local_candidates = [
            dest,
            Path("models/model.pkl"),
            Path("../models/model.pkl"),
            Path("server/models/model.pkl"),
            Path("../server/models/model.pkl"),
            repo_root / ".sentinel" / "models" / "model.pkl",
            repo_root / "models" / "model.pkl",
            repo_root / "server" / "models" / "model.pkl",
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
        """Send periodic machine liveness heartbeat to the server."""
        if not self.api_key:
            return False
        try:
            resp = self._client.post(
                "/api/v1/agents/heartbeat",
                headers=self._headers(),
                json={
                    "status": status,
                    "os": f"{platform.system()} {platform.release()}",
                    "agent_version": __version__,
                    "model_version": model_version,
                    "watched_path": str(self.settings.watch_path.resolve()),
                },
            )
            return resp.status_code == 200
        except httpx.HTTPError as exc:
            logger.warning("Heartbeat failed: %s", exc)
            return False

    def poll_commands(self) -> List[Dict[str, Any]]:
        """Fetch pending remote containment commands (such as stop_process) from the server."""
        if not self.api_key:
            return []
        try:
            resp = self._client.get("/api/v1/agents/commands", headers=self._headers())
            if resp.status_code == 200:
                return resp.json()
            return []
        except httpx.HTTPError:
            return []

    def ack_command(self, command_id: str, success: bool, message: str) -> bool:
        """Report command execution result back to the server."""
        if not self.api_key:
            return False
        try:
            resp = self._client.post(
                f"/api/v1/agents/commands/{command_id}/ack",
                headers=self._headers(),
                json={"success": success, "result_message": message},
            )
            return resp.status_code == 200
        except httpx.HTTPError as exc:
            logger.warning("Command ack failed: %s", exc)
            return False

    def send_telemetry(
        self,
        result: DetectionResult,
        response_report: Optional[ResponseReport] = None,
    ) -> Optional[Dict[str, Any]]:
        """Stream a scored window, process attribution, and optional containment report."""
        if not self.api_key or result.features is None:
            return None

        attack_started_iso: Optional[str] = None
        if result.features.attack_started_at is not None:
            attack_started_iso = datetime.fromtimestamp(
                result.features.attack_started_at, tz=timezone.utc
            ).isoformat()

        payload: Dict[str, Any] = {
            "recorded_at": datetime.now(timezone.utc).isoformat(),
            "attack_started_at": attack_started_iso,
            "events_per_sec": result.features.events_per_sec,
            "renames_per_sec": result.features.renames_per_sec,
            "avg_entropy": result.features.avg_entropy,
            "new_file_rate": result.features.new_file_rate,
            "extension_change_rate": result.features.extension_change_rate,
            "ransom_note_count": result.features.ransom_note_count,
            "ransom_note_files": result.features.ransom_note_files,
            "ransom_note_folders": result.features.ransom_note_folders,
            "total_events": result.features.total_events,
            "process_name": result.features.process_name,
            "process_pid": result.features.process_pid,
            "detected_processes": result.features.detected_processes,
            "is_ransomware": result.is_ransomware,
            "severity": result.severity,
            "risk_level": result.risk_level,
            "detection_layer": result.detection_layer,
            "rule_reasons": result.rule_reasons,
            "ml_probability": result.ml_probability,
            "risk_score": result.risk_score,
            "model_version": result.model_version,
            "affected_files": result.features.affected_files,
            "response_actions": asdict(response_report) if response_report else None,
        }
        try:
            resp = self._client.post("/api/v1/telemetry", headers=self._headers(), json=payload)
            if resp.status_code in (200, 201):
                return resp.json()
            logger.warning("Telemetry ingest returned %s: %s", resp.status_code, resp.text)
            return None
        except httpx.HTTPError as exc:
            logger.warning("Telemetry ingest error: %s", exc)
            return None

    def close(self) -> None:
        self._client.close()
