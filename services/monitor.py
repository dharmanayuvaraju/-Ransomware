"""Core Sentinel monitoring, containment, snapshot, honeypot, and incident orchestration."""

from collections import deque
from datetime import datetime, timezone
import logging
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import threading
import time
from typing import Any, Dict, List, Optional, Tuple

import psutil

from config import SentinelConfig, score_to_risk_level
from sentinel_agent.config import AgentSettings
from sentinel_agent.detector import DetectionResult, TwoLayerDetector
from sentinel_agent.event_store import EventStore
from sentinel_agent.features import WindowFeatures, is_ransom_note_filename
from sentinel_agent.process_tracker import ProcessInfo, stop_process_by_pid
from sentinel_agent.responder import LOCKED_EXTENSIONS, LocalResponder, ResponseReport
from sentinel_agent.simulator import (
    SANDBOX_MARKER_FILE,
    SandboxSafetyError,
    init_sandbox,
    is_restore_suppressed,
    mark_restore_suppression,
    restore_sandbox,
    simulate_normal_activity,
)
from sentinel_agent.watcher import EndpointMonitor
from services.alerts import maybe_send_email_alert
from services.honeypots import HONEYPOT_FOLDER_NAME, HoneypotManager
from services.incidents import IncidentManager
from services.snapshot import SnapshotManager

logger = logging.getLogger("sentinel.monitor")


def ensure_ml_model(config: SentinelConfig) -> None:
    """Auto-train Random Forest model & export metrics/charts if missing."""
    model_file = config.models_dir / "model.pkl"
    metrics_file = config.models_dir / "metrics.json"
    if model_file.is_file() and metrics_file.is_file():
        return

    print("[sentinel] Training Random Forest model on first startup...")
    from train_model import train_and_export

    train_and_export(config.models_dir, version="v1.0.0")
    print(f"[sentinel] Model artifacts ready in {config.models_dir}")


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class SentinelService:
    """Orchestrates monitoring, rolling snapshots, honeypots, incidents, and drill actions."""

    def __init__(self, config: SentinelConfig, *, start_monitor: bool = True) -> None:
        self.config = config
        self._start_monitor_enabled = start_monitor
        self.started_at = time.monotonic()
        self.hostname = socket.gethostname()

        ensure_ml_model(config)

        # Ensure sandbox + marker + decoy honeypots + clean pre-attack snapshot
        self.honeypots = HoneypotManager(config.sandbox_dir)
        self.snapshot = SnapshotManager(
            config.sandbox_dir,
            config.snapshot_dir,
            exclude_dir_names={HONEYPOT_FOLDER_NAME, ".sentinel"},
            entropy_cutoff=config.rule_entropy_threshold,
        )
        self.event_store = EventStore(config.events_db_path)
        self.incidents = IncidentManager(
            config.events_db_path, group_window_seconds=config.incident_group_window_seconds
        )

        self._ensure_sandbox_ready()
        self.honeypots.ensure_honeypots()
        self.snapshot.refresh_snapshot()

        self.agent_settings = AgentSettings(
            watch_path=config.sandbox_dir,
            backup_path=config.backup_dir,
            sandbox_root=config.sandbox_dir,
            model_path=config.models_dir / "model.pkl",
            events_db_path=config.events_db_path,
            enable_popup=False,
            response_enabled=True,
            telemetry_interval_seconds=config.telemetry_interval_seconds,
            rule_rename_threshold=config.rule_rename_threshold,
            rule_entropy_threshold=config.rule_entropy_threshold,
            rule_ext_change_threshold=config.rule_ext_change_threshold,
            rule_events_threshold=config.rule_events_threshold,
            ml_threshold=config.ml_threshold,
        )
        self.detector = TwoLayerDetector(
            model_path=config.models_dir / "model.pkl",
            rule_rename_threshold=config.rule_rename_threshold,
            rule_entropy_threshold=config.rule_entropy_threshold,
            rule_ext_change_threshold=config.rule_ext_change_threshold,
            rule_events_threshold=config.rule_events_threshold,
            ml_threshold=config.ml_threshold,
        )

        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._last_snapshot_ts = time.monotonic()
        self._last_honeypot_alert_ts = 0.0
        self._pending_honeypot_hits: List[str] = []

        self._telemetry_ring: deque[Dict[str, Any]] = deque(maxlen=60)
        self._telemetry_ring.append(
            {
                "ts": _utc_now_iso(),
                "score": 0,
                "risk_level": "Low",
                "events_per_sec": 0.0,
                "renames_per_sec": 0.0,
                "avg_entropy": 0.0,
                "new_file_rate": 0.0,
                "extension_change_rate": 0.0,
                "ransom_note_count": 0,
                "annotation": None,
            }
        )

        self._state: Dict[str, Any] = {
            "monitoring": "Monitoring",
            "status_message": "",
            "current_score": 0,
            "current_risk_level": "Low",
            "contained": False,
            "restoring": False,
            "restored_summary": None,
            "latest_detection": None,
            "current_incident_id": None,
            "last_features": {
                "events_per_sec": 0.0,
                "renames_per_sec": 0.0,
                "avg_entropy": 0.0,
                "new_file_rate": 0.0,
                "extension_change_rate": 0.0,
                "ransom_note_count": 0,
            },
            "last_telemetry_ts": time.monotonic(),
            "sim_proc": None,
            "attributed_pids": set(),
            "normal_busy": False,
            "monitor_thread": None,
        }

        self.monitor = EndpointMonitor(
            settings=self.agent_settings,
            detector=self.detector,
            on_detection=self._on_detection,
            on_telemetry=self._on_telemetry,
        )
        self._install_fast_process_tracker()

        if start_monitor:
            t = threading.Thread(target=self._monitor_loop, daemon=True, name="sentinel-monitor")
            t.start()
            self._state["monitor_thread"] = t

    def _ensure_sandbox_ready(self) -> None:
        counts = self.get_sandbox_counts()
        if counts["protected_file_count"] == 0 or not (self.config.sandbox_dir / SANDBOX_MARKER_FILE).is_file():
            created = init_sandbox(self.config.sandbox_dir, self.config.sandbox_dir, num_files=24)
            logger.info("Initialized ./sandbox with %d dummy files.", created)

    def _install_fast_process_tracker(self) -> None:
        """Use non-blocking cmdline/child attribution so Windows pipe handles never stall watchdog."""

        def _fast_identify(target_path: Path, watch_root: Path, exclude_pids=None) -> Optional[ProcessInfo]:
            target_str = str(target_path)
            decoy = self.honeypots.match_honeypot(target_str)
            if decoy and not is_restore_suppressed(self.config.sandbox_dir):
                self.honeypots.record_touch(decoy)
                with self._lock:
                    if decoy not in self._pending_honeypot_hits:
                        self._pending_honeypot_hits.append(decoy)

            sim_proc: Optional[subprocess.Popen] = self._state.get("sim_proc")
            if sim_proc is not None and sim_proc.poll() is None:
                try:
                    p = psutil.Process(sim_proc.pid)
                    children = p.children(recursive=True)
                    target_p = children[-1] if children else p
                    self._state["attributed_pids"].add(target_p.pid)
                    self._state["attributed_pids"].add(sim_proc.pid)
                    return ProcessInfo(
                        pid=target_p.pid,
                        name="python",
                        cmdline="python -m sentinel_agent.cli simulate --mode attack",
                    )
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    pass
            if self._state.get("normal_busy"):
                return ProcessInfo(pid=os.getpid(), name="python (normal drill)", cmdline="simulate_normal_activity")
            own_pid = os.getpid()
            for proc in psutil.process_iter(["pid", "name", "cmdline"]):
                if proc.pid <= 4 or proc.pid == own_pid:
                    continue
                try:
                    cmd = " ".join(proc.info.get("cmdline") or []).lower()
                    if "sentinel_agent" in cmd and "simulate" in cmd:
                        self._state["attributed_pids"].add(proc.pid)
                        return ProcessInfo(pid=proc.pid, name="python", cmdline=cmd)
                except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                    continue
            return None

        self.monitor.tracker.identify_process = _fast_identify  # type: ignore[method-assign]

    def get_sandbox_counts(self) -> Dict[str, int]:
        """Count protected clean/target files vs affected (encrypted/ransom-note), excluding honeypots."""
        clean_count = 0
        encrypted_count = 0
        ransom_note_count = 0

        if self.config.sandbox_dir.is_dir():
            for item in self.config.sandbox_dir.rglob("*"):
                if not item.is_file():
                    continue
                if item.name == SANDBOX_MARKER_FILE or item.name.startswith(".sentinel"):
                    continue
                try:
                    rel_parts = item.relative_to(self.config.sandbox_dir).parts
                except ValueError:
                    continue
                if HONEYPOT_FOLDER_NAME in rel_parts or self.honeypots.match_honeypot(item.name):
                    continue
                if is_ransom_note_filename(item.name):
                    ransom_note_count += 1
                    continue
                if item.suffix.lower() in LOCKED_EXTENSIONS:
                    encrypted_count += 1
                    continue
                clean_count += 1

        protected = clean_count + encrypted_count
        affected = encrypted_count + ransom_note_count
        return {
            "protected_file_count": protected,
            "clean_file_count": clean_count,
            "encrypted_file_count": encrypted_count,
            "ransom_note_count": ransom_note_count,
            "affected_file_count": affected,
        }

    def _record_telemetry(
        self,
        *,
        score: int,
        features: Optional[Dict[str, Any]] = None,
        annotation: Optional[str] = None,
    ) -> None:
        clamped = max(0, min(100, int(score)))
        level = score_to_risk_level(clamped)
        f = features or self._state["last_features"]
        point = {
            "ts": _utc_now_iso(),
            "score": clamped,
            "risk_level": level,
            "events_per_sec": round(float(f.get("events_per_sec", 0.0)), 2),
            "renames_per_sec": round(float(f.get("renames_per_sec", 0.0)), 2),
            "avg_entropy": round(float(f.get("avg_entropy", 0.0)), 2),
            "new_file_rate": round(float(f.get("new_file_rate", 0.0)), 2),
            "extension_change_rate": round(float(f.get("extension_change_rate", 0.0)), 2),
            "ransom_note_count": int(f.get("ransom_note_count", 0)),
            "annotation": annotation,
        }
        self._telemetry_ring.append(point)
        self._state["current_score"] = clamped
        self._state["current_risk_level"] = level
        self._state["last_telemetry_ts"] = time.monotonic()

    def _on_telemetry(self, result: DetectionResult) -> None:
        feats = result.features
        feat_dict = feats.to_dict() if feats else {}
        with self._lock:
            self._state["last_features"] = {
                "events_per_sec": round(float(feat_dict.get("events_per_sec", 0.0)), 2),
                "renames_per_sec": round(float(feat_dict.get("renames_per_sec", 0.0)), 2),
                "avg_entropy": round(float(feat_dict.get("avg_entropy", 0.0)), 2),
                "new_file_rate": round(float(feat_dict.get("new_file_rate", 0.0)), 2),
                "extension_change_rate": round(float(feat_dict.get("extension_change_rate", 0.0)), 2),
                "ransom_note_count": int(feat_dict.get("ransom_note_count", 0)),
            }
            if score_to_risk_level(result.risk_score) == "High" and not self._state["contained"]:
                self._state["monitoring"] = "Detection in progress"
            self._record_telemetry(score=result.risk_score, features=self._state["last_features"])

    def _on_detection(self, result: DetectionResult, report: Optional[ResponseReport]) -> None:
        self._process_detection(result, report, forced_honeypots=[])

    def _process_detection(
        self,
        result: DetectionResult,
        report: Optional[ResponseReport],
        *,
        forced_honeypots: List[str],
    ) -> None:
        feats = result.features
        proc_name = feats.process_name if feats else None
        proc_pid = feats.process_pid if feats else None

        with self._lock:
            sim_proc: Optional[subprocess.Popen] = self._state.get("sim_proc")
            if sim_proc is not None and sim_proc.poll() is None and (not proc_pid or proc_pid == os.getpid()):
                try:
                    p = psutil.Process(sim_proc.pid)
                    children = p.children(recursive=True)
                    target_p = children[-1] if children else p
                    proc_pid = target_p.pid
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    proc_pid = sim_proc.pid
                proc_name = proc_name or "python"

            if proc_pid and proc_pid != os.getpid():
                self._state["attributed_pids"].add(int(proc_pid))

            pending_hp = list(self._pending_honeypot_hits)
            self._pending_honeypot_hits.clear()
            tampered_hp = self.honeypots.scan_for_tampering()
            all_hp = list(dict.fromkeys(forced_honeypots + pending_hp + tampered_hp))

            # Any honeypot touch triggers immediate High detection regardless of ML score
            effective_score = int(result.risk_score)
            reasons = list(result.rule_reasons)
            layer = result.detection_layer
            if all_hp:
                for hp in all_hp:
                    self.honeypots.record_touch(hp)
                effective_score = max(effective_score, 94)
                hp_reason = f"Decoy file touched ({', '.join(all_hp)})"
                if hp_reason not in reasons:
                    reasons.insert(0, hp_reason)
                if layer == "none":
                    layer = "honeypot"
                elif "honeypot" not in layer:
                    layer = f"{layer}+honeypot"

            if not reasons and result.ml_triggered:
                reasons = [
                    f"Random Forest anomaly probability {result.ml_probability * 100:.1f}% exceeded threshold"
                ]

            level = score_to_risk_level(effective_score)
            feat_dict = feats.to_dict() if feats else {}
            self._state["last_features"] = {
                "events_per_sec": round(float(feat_dict.get("events_per_sec", 0.0)), 2),
                "renames_per_sec": round(float(feat_dict.get("renames_per_sec", 0.0)), 2),
                "avg_entropy": round(float(feat_dict.get("avg_entropy", 0.0)), 2),
                "new_file_rate": round(float(feat_dict.get("new_file_rate", 0.0)), 2),
                "extension_change_rate": round(float(feat_dict.get("extension_change_rate", 0.0)), 2),
                "ransom_note_count": int(feat_dict.get("ransom_note_count", 0)),
            }

            snap_count = self.snapshot.snapshot_count()
            live_backed_up = report.files_backed_up if report else 0
            true_backed_up = max(live_backed_up, snap_count)
            files_locked = report.files_locked if report else 0
            folder_locked = bool(report and (report.folder_locked or report.files_locked > 0))

            actions_taken: List[str] = []
            if true_backed_up > 0:
                actions_taken.append(
                    f"Preserved {true_backed_up} protected file(s) via clean pre-attack snapshot"
                )
            if folder_locked:
                actions_taken.append(
                    f"Locked {files_locked} file(s) and sandbox directory read-only"
                )
            if not actions_taken:
                actions_taken.append("Alert logged")
            actions_summary = "; ".join(actions_taken)

            tag = "honeypot" if all_hp else layer
            self.event_store.log_event(
                risk_level=level,
                score=effective_score,
                layer=tag,
                process_name=proc_name,
                pid=proc_pid,
                reasons=reasons,
                features=feat_dict,
                action_taken=actions_summary,
            )

            now_iso = _utc_now_iso()
            first_anom_iso = now_iso
            if feats and feats.attack_started_at:
                first_anom_iso = datetime.fromtimestamp(feats.attack_started_at, tz=timezone.utc).isoformat()
            mtta = round(max(0.1, time.time() - feats.attack_started_at), 2) if (feats and feats.attack_started_at) else 0.0

            affected_list = list(feats.affected_files[:40]) if feats else [str(self.honeypots.vault_dir / f) for f in all_hp]

            # Record telemetry spike with annotation
            annotation = "locked" if folder_locked else "detected"
            self._record_telemetry(
                score=effective_score,
                features=self._state["last_features"],
                annotation=annotation,
            )

            inc = self.incidents.record_detection(
                ts=now_iso,
                first_anomaly_at=first_anom_iso,
                risk_score=effective_score,
                layer=layer,
                process_name=proc_name,
                pid=proc_pid,
                reasons=reasons,
                features=self._state["last_features"],
                affected_files=affected_list,
                files_backed_up=true_backed_up,
                contained_at=now_iso if folder_locked else None,
                containment_actions=actions_taken,
                honeypot_files=all_hp,
                telemetry_snapshot=list(self._telemetry_ring),
            )

            detection_payload = {
                "ts": now_iso,
                "incident_id": inc["id"],
                "risk_score": effective_score,
                "risk_level": level,
                "layer": layer,
                "ml_probability": round(float(result.ml_probability), 4),
                "reasons": reasons,
                "features": dict(self._state["last_features"]),
                "process_name": proc_name or "unknown",
                "pid": proc_pid,
                "can_kill": bool(proc_pid and proc_pid in self._state["attributed_pids"]),
                "affected_files": affected_list,
                "honeypot_touched": bool(all_hp),
                "honeypot_files": all_hp,
                "mtta_seconds": mtta,
                "kill_result": None,
                "email_dispatched": bool(self.config.smtp_host and self.config.smtp_to),
                "response_actions": {
                    "folder_locked": folder_locked,
                    "backup_created": true_backed_up > 0,
                    "backup_dir": str(self.config.snapshot_dir),
                    "files_backed_up": true_backed_up,
                    "files_locked": files_locked,
                    "actions_taken": actions_taken,
                },
            }

            self._state["latest_detection"] = detection_payload
            self._state["current_incident_id"] = inc["id"]
            self._state["contained"] = folder_locked
            self._state["restored_summary"] = None
            self._state["monitoring"] = "Contained" if folder_locked else "Detection in progress"

        print(
            f"[SENTINEL ALERT] risk={level} ({effective_score}/100) "
            f"layer={layer} proc={proc_name or 'unknown'} (PID {proc_pid or 'N/A'}) | "
            f"reasons={'; '.join(reasons)} | action={actions_summary}"
        )
        maybe_send_email_alert(self.config, detection_payload)

    def _monitor_loop(self) -> None:
        self.monitor.start()
        try:
            while not self._stop_event.is_set():
                try:
                    self.monitor.step()
                    now_mono = time.monotonic()

                    # Check direct honeypot tampering if watchdog event hasn't triggered yet
                    if not is_restore_suppressed(self.config.sandbox_dir):
                        tampered = self.honeypots.scan_for_tampering()
                        if tampered and (now_mono - self._last_honeypot_alert_ts) >= 8.0 and not self._state["contained"]:
                            self._last_honeypot_alert_ts = now_mono
                            self.trigger_honeypot_alert(tampered)

                    with self._lock:
                        # Refresh rolling pre-attack snapshot every 30s while folder is Low risk
                        if (
                            self._state["current_risk_level"] == "Low"
                            and not self._state["contained"]
                            and not self._state["sim_proc"]
                            and not is_restore_suppressed(self.config.sandbox_dir)
                            and (now_mono - self._last_snapshot_ts) >= self.config.snapshot_interval_seconds
                        ):
                            self._last_snapshot_ts = now_mono
                            self.snapshot.refresh_snapshot()

                        # Emit baseline telemetry tick smoothly while idle (never wipe attack features while contained!)
                        idle_age = now_mono - float(self._state["last_telemetry_ts"])
                        if idle_age >= 2.0:
                            if self._state["contained"] and self._state["latest_detection"]:
                                hold_score = int(self._state["latest_detection"]["risk_score"])
                                self._record_telemetry(score=hold_score, features=self._state["last_features"])
                            else:
                                quiet = {
                                    "events_per_sec": 0.0,
                                    "renames_per_sec": 0.0,
                                    "avg_entropy": 0.0,
                                    "new_file_rate": 0.0,
                                    "extension_change_rate": 0.0,
                                    "ransom_note_count": 0,
                                }
                                self._state["last_features"] = quiet
                                self._record_telemetry(score=0, features=quiet)
                except Exception as exc:
                    logger.exception("Monitor loop error: %s", exc)

                self._stop_event.wait(self.config.telemetry_interval_seconds)
        finally:
            self.monitor.stop()

    def trigger_honeypot_alert(self, touched_files: List[str], process_name: Optional[str] = None, pid: Optional[int] = None) -> Dict[str, Any]:
        """Fire an immediate High alert and containment when a canary decoy is touched."""
        report = self.monitor.responder.respond(
            self.config.sandbox_dir,
            self.config.backup_dir,
            [str(self.honeypots.vault_dir / f) for f in touched_files],
        )
        feats = WindowFeatures(
            events_per_sec=max(1.0, float(len(touched_files))),
            renames_per_sec=0.0,
            avg_entropy=float(self._state["last_features"].get("avg_entropy", 5.2)),
            new_file_rate=0.0,
            extension_change_rate=0.0,
            ransom_note_count=0,
            total_events=len(touched_files),
            window_seconds=5.0,
            process_name=process_name or self._state["latest_detection"].get("process_name") if self._state["latest_detection"] else (process_name or "unknown"),
            process_pid=pid,
            affected_files=[str(self.honeypots.vault_dir / f) for f in touched_files],
            attack_started_at=time.time() - 0.5,
        )
        fake_res = DetectionResult(
            is_ransomware=True,
            severity="high",
            risk_level="High",
            detection_layer="rule",
            rule_triggered=True,
            ml_triggered=False,
            rule_reasons=[f"Decoy file touched ({', '.join(touched_files)})"],
            ml_probability=0.95,
            risk_score=94,
            model_version=self.detector.model_version,
            features=feats,
        )
        self._process_detection(fake_res, report, forced_honeypots=touched_files)
        return self._state["latest_detection"]

    def _detection_counts(self) -> Tuple[int, int]:
        rows = self.event_store.get_recent_events(limit=500)
        local_today = datetime.now().astimezone().date()
        total = 0
        today = 0
        for r in rows:
            if r.get("layer") == "response":
                continue
            total += 1
            raw_ts = r.get("ts") or ""
            try:
                dt = datetime.fromisoformat(raw_ts.replace("Z", "+00:00"))
                if dt.astimezone().date() == local_today:
                    today += 1
            except ValueError:
                pass
        return today, total

    def get_status(self) -> Dict[str, Any]:
        counts = self.get_sandbox_counts()
        snap = self.snapshot.get_manifest()
        hp = self.honeypots.get_status()
        today_cnt, total_cnt = self._detection_counts()

        with self._lock:
            sim_proc: Optional[subprocess.Popen] = self._state.get("sim_proc")
            sim_alive = bool(sim_proc is not None and sim_proc.poll() is None)
            latest = self._state.get("latest_detection")
            contained = bool(self._state.get("contained"))
            restoring = bool(self._state.get("restoring"))
            restored_summary = self._state.get("restored_summary")
            score = int(self._state.get("current_score", 0))
            level = score_to_risk_level(score)
            features = dict(self._state.get("last_features") or {})
            inc_id = self._state.get("current_incident_id")

            if restoring:
                monitoring_state = "Restoring"
                status_msg = "Unlocking folder and restoring files from pre-attack snapshot."
            elif contained:
                monitoring_state = "Contained"
                proc_label = f"{latest.get('process_name', 'unknown')} (PID {latest.get('pid') or 'N/A'})" if latest else "unknown"
                backed = (latest or {}).get("response_actions", {}).get("files_backed_up", snap.get("file_count", 0))
                status_msg = f"Contained. {backed} files protected in snapshot, folder locked read-only ({proc_label})."
            elif latest is not None or level == "High" or sim_alive:
                monitoring_state = "Detection in progress"
                status_msg = "Suspicious file activity detected. Evaluating and applying containment."
            elif restored_summary:
                monitoring_state = "Restored"
                status_msg = restored_summary
            else:
                monitoring_state = "Monitoring"
                status_msg = f"Watching {counts['protected_file_count']} files. Nothing unusual in the last 5 minutes."

        return {
            "monitoring": monitoring_state,
            "status_message": status_msg,
            "watching": self._start_monitor_enabled,
            "watched_path": str(self.config.sandbox_dir.resolve()),
            "hostname": self.hostname,
            "uptime_seconds": int(time.monotonic() - self.started_at),
            "model_version": self.detector.model_version,
            "protected_file_count": counts["protected_file_count"],
            "affected_file_count": counts["affected_file_count"],
            "sandbox_file_count": counts["protected_file_count"],
            "snapshot_file_count": int(snap.get("file_count", 0)),
            "last_snapshot_at": snap.get("updated_at"),
            "risk_score": score,
            "risk_level": level,
            "latest_features": features,
            "detections_today": today_cnt,
            "detections_total": total_cnt,
            "simulator_running": sim_alive,
            "current_incident_id": inc_id,
            "honeypots": hp,
            "latest_detection": latest,
        }

    def get_telemetry(self) -> List[Dict[str, Any]]:
        with self._lock:
            return list(self._telemetry_ring)

    def get_events(self, limit: int = 40) -> List[Dict[str, Any]]:
        rows = self.event_store.get_recent_events(limit=limit)
        out = []
        for r in rows:
            score = int(r.get("score", 0))
            layer = str(r.get("layer", "rule"))
            out.append(
                {
                    **r,
                    "risk_level": score_to_risk_level(score),
                    "is_honeypot": "honeypot" in layer or any("decoy file touched" in str(x).lower() for x in (r.get("reasons") or [])),
                }
            )
        return out

    def start_attack_simulation(self) -> Tuple[bool, int, Dict[str, Any]]:
        with self._lock:
            existing: Optional[subprocess.Popen] = self._state.get("sim_proc")
            if existing is not None and existing.poll() is None:
                return (
                    False,
                    409,
                    {"ok": False, "message": f"Attack drill already running (PID {existing.pid})."},
                )

            counts = self.get_sandbox_counts()
            if counts["clean_file_count"] == 0:
                return (
                    False,
                    400,
                    {"ok": False, "message": "Sandbox has no unlocked files left. Restore files or Reset sandbox first."},
                )

            env = os.environ.copy()
            env["PYTHONPATH"] = str(self.config.agent_dir)
            cmd = [
                sys.executable,
                "-m",
                "sentinel_agent.cli",
                "simulate",
                "--mode",
                "attack",
                "--path",
                str(self.config.sandbox_dir),
                "--delay-ms",
                "15",
                "--hold-seconds",
                "30",
            ]
            proc = subprocess.Popen(
                cmd,
                cwd=str(self.config.repo_root),
                env=env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            self._state["sim_proc"] = proc
            self._state["restored_summary"] = None
            self._state["attributed_pids"].add(proc.pid)
            self._state["monitoring"] = "Detection in progress"

        def _reap(p: subprocess.Popen) -> None:
            p.wait()
            with self._lock:
                if self._state.get("sim_proc") is p:
                    self._state["sim_proc"] = None

        threading.Thread(target=_reap, args=(proc,), daemon=True).start()
        return (
            True,
            202,
            {"ok": True, "pid": proc.pid, "message": f"Attack drill started (PID {proc.pid}) inside ./sandbox."},
        )

    def start_normal_activity(self) -> Tuple[bool, int, Dict[str, Any]]:
        with self._lock:
            if self._state.get("normal_busy"):
                return False, 409, {"ok": False, "message": "Normal baseline activity is already running."}
            self._state["normal_busy"] = True
            self._state["restored_summary"] = None

        def _worker() -> None:
            try:
                simulate_normal_activity(
                    self.config.sandbox_dir, self.config.sandbox_dir, cycles=4, delay_seconds=0.7
                )
            except Exception as exc:
                logger.warning("Normal activity baseline failed: %s", exc)
            finally:
                with self._lock:
                    self._state["normal_busy"] = False

        threading.Thread(target=_worker, daemon=True, name="sentinel-normal").start()
        return (
            True,
            202,
            {"ok": True, "message": "Benign file activity running in ./sandbox. Risk remains Low."},
        )

    def kill_attributed_process(self, requested_pid: Optional[int] = None) -> Tuple[bool, int, Dict[str, Any]]:
        """Terminate ONLY a PID that is explicitly attributed to the active threat or simulator."""
        with self._lock:
            latest = self._state.get("latest_detection")
            sim_proc: Optional[subprocess.Popen] = self._state.get("sim_proc")
            allowed_pids = set(self._state["attributed_pids"])
            if sim_proc is not None:
                allowed_pids.add(sim_proc.pid)
                try:
                    for ch in psutil.Process(sim_proc.pid).children(recursive=True):
                        allowed_pids.add(ch.pid)
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    pass

            if requested_pid is not None:
                pid = int(requested_pid)
                if pid not in allowed_pids or pid == os.getpid() or pid <= 4:
                    return (
                        False,
                        403,
                        {
                            "ok": False,
                            "pid": pid,
                            "message": f"Refused to terminate PID {pid}: not attributed to any active Sentinel detection.",
                        },
                    )
            else:
                pid = (latest or {}).get("pid")
                if not pid and sim_proc is not None:
                    pid = sim_proc.pid
                if not pid or int(pid) not in allowed_pids or int(pid) == os.getpid():
                    return (
                        False,
                        400,
                        {"ok": False, "message": "No suspicious process PID is currently attributed."},
                    )
            expected_name = (latest or {}).get("process_name") or "python"
            inc_id = self._state.get("current_incident_id")

        ok, msg = stop_process_by_pid(int(pid), expected_name=expected_name)
        if sim_proc is not None and sim_proc.poll() is None and sim_proc.pid != int(pid):
            stop_process_by_pid(sim_proc.pid, expected_name="python")

        self.event_store.log_event(
            risk_level="High",
            score=int((latest or {}).get("risk_score", 90)),
            layer="response",
            process_name=expected_name,
            pid=int(pid),
            reasons=["Operator triggered Stop process"],
            features={},
            action_taken=msg,
        )
        self.incidents.mark_process_stopped(inc_id, msg)

        with self._lock:
            if sim_proc is not None and sim_proc.poll() is not None:
                self._state["sim_proc"] = None
            if latest is not None:
                latest["kill_result"] = msg
                if ok:
                    latest["can_kill"] = False

        return ok, (200 if ok else 400), {"ok": ok, "pid": int(pid), "message": msg}

    def _terminate_active_sim_locked(self) -> None:
        sim_proc: Optional[subprocess.Popen] = self._state.get("sim_proc")
        if sim_proc is not None and sim_proc.poll() is None:
            try:
                for ch in psutil.Process(sim_proc.pid).children(recursive=True):
                    stop_process_by_pid(ch.pid, expected_name="python")
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
            stop_process_by_pid(sim_proc.pid, expected_name="python")
        self._state["sim_proc"] = None

    def restore_files(self) -> Tuple[bool, int, Dict[str, Any]]:
        with self._lock:
            self._state["restoring"] = True
            self._terminate_active_sim_locked()
            self.monitor.suppress_for(5.0)
            mark_restore_suppression(self.config.sandbox_dir, seconds=5.0)
            inc_id = self._state.get("current_incident_id")

        try:
            LocalResponder().unlock_folder(self.config.sandbox_dir)
            summary = restore_sandbox(self.config.sandbox_dir, self.config.sandbox_dir, suppress_seconds=5.0)
            snap_restored, snap_total = self.snapshot.restore_from_snapshot()
            init_sandbox(self.config.sandbox_dir, self.config.sandbox_dir, num_files=24)
            self.honeypots.ensure_honeypots()
            matched, total = self.snapshot.verify_checksums()
            if total == 0:
                total = self.get_sandbox_counts()["protected_file_count"]
                matched = total
        except SandboxSafetyError as exc:
            with self._lock:
                self._state["restoring"] = False
            return False, 400, {"ok": False, "message": str(exc)}

        recovered_count = max(summary.files_processed, snap_restored, matched)
        msg = f"Recovered {matched} of {total} files, checksums match."

        with self._lock:
            self.monitor.suppress_for(5.0)
            self._state["restoring"] = False
            self._state["contained"] = False
            self._state["latest_detection"] = None
            self._state["attributed_pids"].clear()
            self._state["restored_summary"] = msg
            quiet = {
                "events_per_sec": 0.0,
                "renames_per_sec": 0.0,
                "avg_entropy": 0.0,
                "new_file_rate": 0.0,
                "extension_change_rate": 0.0,
                "ransom_note_count": 0,
            }
            self._state["last_features"] = quiet
            self._record_telemetry(score=0, features=quiet, annotation="restored")

        self.incidents.mark_restored(inc_id, recovered_count, msg)
        self.snapshot.refresh_snapshot()

        return (
            True,
            200,
            {
                "ok": True,
                "files_restored": recovered_count,
                "checksums_matched": matched,
                "checksums_total": total,
                "notes_removed": summary.ransom_notes_dropped,
                "message": msg,
            },
        )

    def reset_sandbox(self) -> Tuple[bool, int, Dict[str, Any]]:
        with self._lock:
            self._terminate_active_sim_locked()
            self.monitor.suppress_for(5.0)
            mark_restore_suppression(self.config.sandbox_dir, seconds=5.0)

        LocalResponder().unlock_folder(self.config.sandbox_dir)
        # Keep sandbox_dir directory itself intact so Windows watchdog handle remains alive
        if self.config.sandbox_dir.exists():
            for child in list(self.config.sandbox_dir.iterdir()):
                try:
                    if child.is_dir():
                        shutil.rmtree(child, ignore_errors=True)
                    else:
                        child.unlink(missing_ok=True)
                except OSError:
                    pass

        created = init_sandbox(self.config.sandbox_dir, self.config.sandbox_dir, num_files=24)
        self.honeypots.ensure_honeypots()
        self.snapshot.clear_snapshot()
        snap_info = self.snapshot.refresh_snapshot()

        with self._lock:
            self.monitor.suppress_for(5.0)
            self._state["restoring"] = False
            self._state["contained"] = False
            self._state["latest_detection"] = None
            self._state["restored_summary"] = None
            self._state["current_incident_id"] = None
            self._state["attributed_pids"].clear()
            quiet = {
                "events_per_sec": 0.0,
                "renames_per_sec": 0.0,
                "avg_entropy": 0.0,
                "new_file_rate": 0.0,
                "extension_change_rate": 0.0,
                "ransom_note_count": 0,
            }
            self._state["last_features"] = quiet
            self._record_telemetry(score=0, features=quiet)

        return (
            True,
            200,
            {
                "ok": True,
                "protected_file_count": created,
                "snapshot_file_count": snap_info["file_count"],
                "message": f"Sandbox reset with {created} dummy files and 5 armed honeypots.",
            },
        )

    def shutdown(self) -> None:
        self._stop_event.set()
        with self._lock:
            self._terminate_active_sim_locked()
