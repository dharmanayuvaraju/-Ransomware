"""Sentinel — Ransomware Early-Warning System (Single-Process Flask Application).

Entry point for running the behaviour-based ransomware monitor, ML model
auto-setup, local REST JSON API, and dark SOC dashboard on localhost:5000.
"""

from collections import deque
from datetime import datetime, timezone
from email.message import EmailMessage
import json
import logging
import os
from pathlib import Path
import shutil
import smtplib
import subprocess
import sys
import threading
import time
from typing import Any, Dict, List, Optional

from flask import Flask, jsonify, make_response, render_template, send_from_directory

REPO_ROOT = Path(__file__).resolve().parent
AGENT_DIR = REPO_ROOT / "agent"
MODELS_DIR = REPO_ROOT / "models"
SANDBOX_DIR = REPO_ROOT / "sandbox"
BACKUP_DIR = REPO_ROOT / ".sentinel_backup"
EVENTS_DB_PATH = AGENT_DIR / ".sentinel" / "events.db"

if str(AGENT_DIR) not in sys.path:
    sys.path.insert(0, str(AGENT_DIR))

from sentinel_agent.config import AgentSettings
from sentinel_agent.detector import DetectionResult, TwoLayerDetector
from sentinel_agent.event_store import EventStore
from sentinel_agent.process_tracker import ProcessInfo, stop_process_by_pid
from sentinel_agent.responder import LOCKED_EXTENSIONS, LocalResponder, ResponseReport
from sentinel_agent.simulator import (
    SANDBOX_MARKER_FILE,
    SandboxSafetyError,
    init_sandbox,
    mark_restore_suppression,
    restore_sandbox,
    simulate_normal_activity,
)
from sentinel_agent.watcher import EndpointMonitor

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
)
logger = logging.getLogger("sentinel.app")


def _load_dotenv(env_path: Path) -> None:
    """Populate os.environ from an optional .env file without extra dependencies."""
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
    except OSError as exc:
        logger.warning("Could not read .env file: %s", exc)


def score_to_risk_level(score: int) -> str:
    """Strict 3-tier abstract scale: Low (<35), Medium (35-69), High (70+)."""
    if score >= 70:
        return "High"
    if score >= 35:
        return "Medium"
    return "Low"


def ensure_ml_model() -> None:
    """Auto-train Random Forest model and export metrics/charts if artifacts are missing."""
    model_file = MODELS_DIR / "model.pkl"
    metrics_file = MODELS_DIR / "metrics.json"
    if model_file.is_file() and metrics_file.is_file():
        return

    print("[sentinel] ML model artifacts missing — training Random Forest classifier...")
    from train_model import train_and_export

    train_and_export(MODELS_DIR, version="v1.0.0")
    print("[sentinel] Model training complete and saved to ./models/")


def count_sandbox_files() -> int:
    """Count protected user/dummy files inside ./sandbox (excluding internal marker)."""
    if not SANDBOX_DIR.is_dir():
        return 0
    return sum(
        1
        for p in SANDBOX_DIR.rglob("*")
        if p.is_file() and not p.name.startswith(".sentinel")
    )


def ensure_sandbox() -> None:
    """Create ./sandbox with realistic dummy files if missing or empty."""
    if count_sandbox_files() == 0 or not (SANDBOX_DIR / SANDBOX_MARKER_FILE).is_file():
        created = init_sandbox(SANDBOX_DIR, SANDBOX_DIR, num_files=24)
        logger.info("Initialized ./sandbox with %d protected dummy files.", created)


def _send_email_alert_async(detection: Dict[str, Any]) -> None:
    """Optionally send one SMTP alert email when SMTP env vars are configured."""
    host = os.getenv("SENTINEL_SMTP_HOST", "").strip()
    recipient = os.getenv("SENTINEL_SMTP_TO", "").strip()
    if not host or not recipient:
        return

    port_str = os.getenv("SENTINEL_SMTP_PORT", "587").strip()
    try:
        port = int(port_str)
    except ValueError:
        port = 587
    username = os.getenv("SENTINEL_SMTP_USERNAME", "").strip()
    password = os.getenv("SENTINEL_SMTP_PASSWORD", "").strip()
    sender = os.getenv("SENTINEL_SMTP_FROM", "Sentinel Alerts <alerts@localhost>").strip()

    def _worker() -> None:
        try:
            msg = EmailMessage()
            msg["Subject"] = (
                f"[Sentinel {detection['risk_level']} Alert] "
                f"Score {detection['risk_score']}/100 ({detection['layer']})"
            )
            msg["From"] = sender
            msg["To"] = recipient
            reasons = "\n - ".join(detection.get("reasons") or ["ML behavioural anomaly"])
            proc = (
                f"{detection.get('process_name') or 'unknown'} "
                f"(PID {detection.get('pid') or 'N/A'})"
            )
            actions = "; ".join(
                (detection.get("response_actions") or {}).get("actions_taken") or ["Alert logged"]
            )
            msg.set_content(
                "Sentinel Ransomware Early-Warning Alert\n"
                "========================================\n"
                f"Timestamp   : {detection['ts']}\n"
                f"Risk Level  : {detection['risk_level']} ({detection['risk_score']}/100)\n"
                f"Layer       : {detection['layer']}\n"
                f"Process     : {proc}\n"
                f"Reasons:\n - {reasons}\n"
                f"Containment : {actions}\n"
            )
            with smtplib.SMTP(host, port, timeout=6) as smtp:
                smtp.ehlo()
                try:
                    smtp.starttls()
                except smtplib.SMTPException:
                    pass
                if username and password:
                    smtp.login(username, password)
                smtp.send_message(msg)
            logger.info("Alert email dispatched to %s via %s:%d", recipient, host, port)
        except Exception as exc:
            logger.warning("Optional SMTP alert failed (non-fatal): %s", exc)

    threading.Thread(target=_worker, daemon=True, name="sentinel-smtp").start()


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def create_app(*, start_monitor: bool = True) -> Flask:
    """Application factory creating the Flask app and starting the sandbox monitor."""
    _load_dotenv(REPO_ROOT / ".env")
    ensure_ml_model()
    ensure_sandbox()

    app = Flask(__name__, template_folder=str(REPO_ROOT / "templates"))
    app.config["SEND_FILE_MAX_AGE_DEFAULT"] = 0
    app.config["TEMPLATES_AUTO_RELOAD"] = True

    event_store = EventStore(EVENTS_DB_PATH)
    settings = AgentSettings(
        watch_path=SANDBOX_DIR,
        backup_path=BACKUP_DIR,
        sandbox_root=SANDBOX_DIR,
        model_path=MODELS_DIR / "model.pkl",
        events_db_path=EVENTS_DB_PATH,
        enable_popup=False,
        response_enabled=True,
        telemetry_interval_seconds=1.5,
    )
    detector = TwoLayerDetector(
        model_path=MODELS_DIR / "model.pkl",
        rule_rename_threshold=settings.rule_rename_threshold,
        rule_entropy_threshold=settings.rule_entropy_threshold,
        rule_ext_change_threshold=settings.rule_ext_change_threshold,
        rule_events_threshold=settings.rule_events_threshold,
        ml_threshold=settings.ml_threshold,
    )

    state_lock = threading.Lock()
    telemetry_ring: deque[Dict[str, Any]] = deque(maxlen=60)
    telemetry_ring.append(
        {
            "ts": _utc_now_iso(),
            "score": 0,
            "risk_level": "Low",
            "events_per_sec": 0.0,
            "renames_per_sec": 0.0,
            "avg_entropy": 0.0,
            "ransom_note_count": 0,
        }
    )

    runtime_state: Dict[str, Any] = {
        "current_score": 0,
        "current_risk_level": "Low",
        "contained": False,
        "latest_detection": None,
        "last_telemetry_ts": time.monotonic(),
        "sim_proc": None,  # Optional[subprocess.Popen]
        "normal_busy": False,
        "monitor_thread": None,
        "stop_event": threading.Event(),
    }

    def _record_telemetry_point(
        *,
        score: int,
        events_per_sec: float = 0.0,
        renames_per_sec: float = 0.0,
        avg_entropy: float = 0.0,
        ransom_note_count: int = 0,
    ) -> None:
        clamped = max(0, min(100, int(score)))
        level = score_to_risk_level(clamped)
        telemetry_ring.append(
            {
                "ts": _utc_now_iso(),
                "score": clamped,
                "risk_level": level,
                "events_per_sec": round(float(events_per_sec), 2),
                "renames_per_sec": round(float(renames_per_sec), 2),
                "avg_entropy": round(float(avg_entropy), 2),
                "ransom_note_count": int(ransom_note_count),
            }
        )
        runtime_state["current_score"] = clamped
        runtime_state["current_risk_level"] = level
        runtime_state["last_telemetry_ts"] = time.monotonic()

    def _on_detection(result: DetectionResult, report: Optional[ResponseReport]) -> None:
        feats = result.features
        proc_name = feats.process_name if feats else None
        proc_pid = feats.process_pid if feats else None

        with state_lock:
            sim_proc: Optional[subprocess.Popen] = runtime_state.get("sim_proc")
            # Ensure browser-started simulator subprocess is accurately attributable & killable
            if sim_proc is not None and sim_proc.poll() is None and (not proc_pid or proc_pid == os.getpid()):
                proc_pid = sim_proc.pid
                proc_name = proc_name or "python -m sentinel_agent.cli simulate"

            level = score_to_risk_level(result.risk_score)
            reasons = list(result.rule_reasons)
            if not reasons and result.ml_triggered:
                reasons = [
                    f"Random Forest anomaly probability {result.ml_probability * 100:.1f}% exceeded threshold"
                ]

            actions_taken = list(report.actions_taken) if report else ["Alert logged (containment disabled)"]
            actions_summary = "; ".join(actions_taken)
            feat_dict = feats.to_dict() if feats else {}

            event_store.log_event(
                risk_level=level,
                score=result.risk_score,
                layer=result.detection_layer,
                process_name=proc_name,
                pid=proc_pid,
                reasons=reasons,
                features=feat_dict,
                action_taken=actions_summary,
            )

            mtta = 0.0
            if feats and feats.attack_started_at:
                mtta = round(max(0.1, time.time() - feats.attack_started_at), 2)

            detection_payload = {
                "ts": _utc_now_iso(),
                "risk_score": int(result.risk_score),
                "risk_level": level,
                "layer": result.detection_layer,
                "ml_probability": round(float(result.ml_probability), 4),
                "reasons": reasons,
                "process_name": proc_name or "unknown",
                "pid": proc_pid,
                "can_kill": bool(proc_pid and proc_pid != os.getpid()),
                "affected_files": list(feats.affected_files[:20]) if feats else [],
                "mtta_seconds": mtta,
                "kill_result": None,
                "response_actions": {
                    "folder_locked": bool(report and report.folder_locked),
                    "backup_created": bool(report and report.backup_created),
                    "backup_dir": report.backup_dir if report else "",
                    "files_backed_up": report.files_backed_up if report else 0,
                    "files_locked": report.files_locked if report else 0,
                    "actions_taken": actions_taken,
                },
            }
            runtime_state["latest_detection"] = detection_payload
            runtime_state["contained"] = bool(report and (report.folder_locked or report.files_locked > 0))

            _record_telemetry_point(
                score=result.risk_score,
                events_per_sec=feats.events_per_sec if feats else 0.0,
                renames_per_sec=feats.renames_per_sec if feats else 0.0,
                avg_entropy=feats.avg_entropy if feats else 0.0,
                ransom_note_count=feats.ransom_note_count if feats else 0,
            )

        print(
            f"[SENTINEL ALERT] risk={level} ({result.risk_score}/100) "
            f"layer={result.detection_layer} proc={proc_name or 'unknown'} (PID {proc_pid or 'N/A'}) | "
            f"reasons={'; '.join(reasons)} | action={actions_summary}"
        )
        _send_email_alert_async(detection_payload)

    def _on_telemetry(result: DetectionResult) -> None:
        feats = result.features
        with state_lock:
            _record_telemetry_point(
                score=result.risk_score,
                events_per_sec=feats.events_per_sec if feats else 0.0,
                renames_per_sec=feats.renames_per_sec if feats else 0.0,
                avg_entropy=feats.avg_entropy if feats else 0.0,
                ransom_note_count=feats.ransom_note_count if feats else 0,
            )

    monitor = EndpointMonitor(
        settings=settings,
        detector=detector,
        on_detection=_on_detection,
        on_telemetry=_on_telemetry,
    )

    # Replace heavy per-process open_files() scan on Windows GUI hosts with fast cmdline/child attribution
    # so watchdog event callbacks never stall behind browser/IDE pipe handles.
    import psutil

    def _fast_identify_process(target_path: Path, watch_root: Path, exclude_pids=None) -> Optional[ProcessInfo]:
        sim_proc: Optional[subprocess.Popen] = runtime_state.get("sim_proc")
        if sim_proc is not None and sim_proc.poll() is None:
            try:
                p = psutil.Process(sim_proc.pid)
                children = p.children(recursive=True)
                target_p = children[-1] if children else p
                return ProcessInfo(
                    pid=target_p.pid,
                    name="python -m sentinel_agent.cli simulate",
                    cmdline="python -m sentinel_agent.cli simulate --mode attack",
                )
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
        if runtime_state.get("normal_busy"):
            return ProcessInfo(pid=os.getpid(), name="python (normal baseline)", cmdline="simulate_normal_activity")
        own_pid = os.getpid()
        for proc in psutil.process_iter(["pid", "name", "cmdline"]):
            if proc.pid <= 4 or proc.pid == own_pid:
                continue
            try:
                cmd = " ".join(proc.info.get("cmdline") or []).lower()
                if "sentinel_agent" in cmd and "simulate" in cmd:
                    return ProcessInfo(pid=proc.pid, name="python -m sentinel_agent.cli simulate", cmdline=cmd)
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue
        return None

    monitor.tracker.identify_process = _fast_identify_process  # type: ignore[method-assign]

    def _monitor_loop() -> None:
        monitor.start()
        try:
            while not runtime_state["stop_event"].is_set():
                try:
                    monitor.step()
                    # Emit an idle baseline sample every ~2s so the live chart rolls smoothly
                    with state_lock:
                        idle_age = time.monotonic() - float(runtime_state["last_telemetry_ts"])
                        if idle_age >= 2.0:
                            hold_score = int(runtime_state["current_score"]) if runtime_state["contained"] else 0
                            _record_telemetry_point(score=hold_score)
                except Exception as exc:
                    logger.exception("Monitor loop cycle failed: %s", exc)
                runtime_state["stop_event"].wait(settings.telemetry_interval_seconds)
        finally:
            monitor.stop()

    if start_monitor:
        t = threading.Thread(target=_monitor_loop, daemon=True, name="sentinel-monitor")
        t.start()
        runtime_state["monitor_thread"] = t

    app.extensions["sentinel_monitor"] = monitor
    app.extensions["sentinel_state"] = runtime_state

    def _terminate_active_sim() -> None:
        proc: Optional[subprocess.Popen] = runtime_state.get("sim_proc")
        if proc is not None and proc.poll() is None:
            stop_process_by_pid(proc.pid, expected_name="python")
        runtime_state["sim_proc"] = None

    def _detections_today_count() -> int:
        today_prefix = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        rows = event_store.get_recent_events(limit=200)
        return sum(
            1
            for r in rows
            if r.get("ts", "").startswith(today_prefix) and r.get("layer") != "response"
        )

    @app.after_request
    def _disable_cache(resp):
        resp.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
        resp.headers["Pragma"] = "no-cache"
        resp.headers["Expires"] = "0"
        return resp

    @app.route("/")
    def index():
        return make_response(render_template("index.html"))

    @app.route("/models/<path:filename>")
    def serve_model_asset(filename: str):
        return send_from_directory(str(MODELS_DIR), filename)

    @app.get("/api/status")
    def api_status():
        with state_lock:
            sim_proc: Optional[subprocess.Popen] = runtime_state.get("sim_proc")
            sim_alive = bool(sim_proc is not None and sim_proc.poll() is None)
            latest = runtime_state.get("latest_detection")
            contained = bool(runtime_state.get("contained"))
            score = int(runtime_state.get("current_score", 0))
            level = score_to_risk_level(score)

            if contained:
                monitoring_state = "Contained"
            elif latest is not None or level == "High":
                monitoring_state = "Threat Detected"
            else:
                monitoring_state = "Monitoring"

        return jsonify(
            {
                "monitoring": monitoring_state,
                "watching": start_monitor,
                "watched_path": str(SANDBOX_DIR.resolve()),
                "model_version": detector.model_version,
                "sandbox_file_count": count_sandbox_files(),
                "risk_score": score,
                "risk_level": level,
                "detections_today": _detections_today_count(),
                "simulator_running": sim_alive,
                "latest_detection": latest,
            }
        )

    @app.get("/api/telemetry")
    def api_telemetry():
        with state_lock:
            points = list(telemetry_ring)
        return jsonify({"points": points})

    @app.get("/api/events")
    def api_events():
        rows = event_store.get_recent_events(limit=30)
        normalized = []
        for r in rows:
            s = int(r.get("score", 0))
            normalized.append({**r, "risk_level": score_to_risk_level(s)})
        return jsonify({"events": normalized})

    @app.get("/api/metrics")
    def api_metrics():
        metrics_file = MODELS_DIR / "metrics.json"
        if not metrics_file.is_file():
            return jsonify({"error": "metrics.json not found"}), 404
        data = json.loads(metrics_file.read_text(encoding="utf-8"))
        data["confusion_matrix_url"] = "/models/confusion_matrix.png"
        data["feature_importance_url"] = "/models/feature_importance.png"
        return jsonify(data)

    @app.post("/api/simulate")
    def api_simulate():
        with state_lock:
            existing: Optional[subprocess.Popen] = runtime_state.get("sim_proc")
            if existing is not None and existing.poll() is None:
                return jsonify(
                    {
                        "ok": False,
                        "message": f"Simulation already running (PID {existing.pid}). Stop it or restore first.",
                    }
                ), 409

            clean_targets = [
                p
                for p in SANDBOX_DIR.rglob("*")
                if p.is_file()
                and p.name != SANDBOX_MARKER_FILE
                and p.suffix.lower() not in LOCKED_EXTENSIONS
                and not p.name.startswith(("HOW_TO_DECRYPT", "RECOVER_FILES"))
            ]
            if not clean_targets:
                return jsonify(
                    {
                        "ok": False,
                        "message": "Sandbox has no unlocked target files. Click Restore Files or Reset Demo first.",
                    }
                ), 400

            env = os.environ.copy()
            env["PYTHONPATH"] = str(AGENT_DIR)
            cmd = [
                sys.executable,
                "-m",
                "sentinel_agent.cli",
                "simulate",
                "--mode",
                "attack",
                "--path",
                str(SANDBOX_DIR),
                "--delay-ms",
                "15",
                "--hold-seconds",
                "30",
            ]
            proc = subprocess.Popen(
                cmd,
                cwd=str(REPO_ROOT),
                env=env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            runtime_state["sim_proc"] = proc

        def _reap(p: subprocess.Popen) -> None:
            p.wait()
            with state_lock:
                if runtime_state.get("sim_proc") is p:
                    runtime_state["sim_proc"] = None

        threading.Thread(target=_reap, args=(proc,), daemon=True).start()
        return jsonify(
            {
                "ok": True,
                "pid": proc.pid,
                "message": f"Safe ransomware simulation started (PID {proc.pid}) inside ./sandbox.",
            }
        ), 202

    @app.post("/api/normal")
    def api_normal():
        with state_lock:
            if runtime_state.get("normal_busy"):
                return jsonify({"ok": False, "message": "Normal activity baseline already running."}), 409
            runtime_state["normal_busy"] = True

        def _worker() -> None:
            try:
                simulate_normal_activity(SANDBOX_DIR, SANDBOX_DIR, cycles=4, delay_seconds=0.7)
            except Exception as exc:
                logger.warning("Normal activity simulation failed: %s", exc)
            finally:
                with state_lock:
                    runtime_state["normal_busy"] = False

        threading.Thread(target=_worker, daemon=True, name="sentinel-normal-sim").start()
        return jsonify(
            {
                "ok": True,
                "message": "Benign office/editor file activity started in ./sandbox (expect Low risk, 0 alerts).",
            }
        ), 202

    @app.post("/api/kill")
    def api_kill():
        with state_lock:
            latest = runtime_state.get("latest_detection")
            sim_proc: Optional[subprocess.Popen] = runtime_state.get("sim_proc")
            pid = (latest or {}).get("pid")
            expected_name = (latest or {}).get("process_name")
            if (not pid or pid == os.getpid()) and sim_proc is not None:
                pid = sim_proc.pid
                expected_name = expected_name or "python"

        if not pid:
            return jsonify({"ok": False, "message": "No suspicious process PID is currently tracked."}), 400

        ok, msg = stop_process_by_pid(int(pid), expected_name=expected_name)
        # Also ensure the parent venv launcher stub exits cleanly if alive
        if sim_proc is not None and sim_proc.poll() is None and sim_proc.pid != int(pid):
            stop_process_by_pid(sim_proc.pid, expected_name="python")
        event_store.log_event(
            risk_level="High",
            score=int((latest or {}).get("risk_score", 90)),
            layer="response",
            process_name=expected_name or "process",
            pid=int(pid),
            reasons=["Operator clicked Stop Suspicious Process"],
            features={},
            action_taken=msg,
        )
        with state_lock:
            if sim_proc is not None and sim_proc.poll() is not None:
                runtime_state["sim_proc"] = None
            if latest is not None:
                latest["kill_result"] = msg
                if ok:
                    latest["can_kill"] = False

        status_code = 200 if ok else 400
        return jsonify({"ok": ok, "pid": int(pid), "message": msg}), status_code

    @app.post("/api/restore")
    def api_restore():
        with state_lock:
            _terminate_active_sim()
            monitor.suppress_for(5.0)
            mark_restore_suppression(SANDBOX_DIR, seconds=5.0)

        try:
            LocalResponder().unlock_folder(SANDBOX_DIR)
            summary = restore_sandbox(SANDBOX_DIR, SANDBOX_DIR, suppress_seconds=5.0)
            init_sandbox(SANDBOX_DIR, SANDBOX_DIR, num_files=24)
        except SandboxSafetyError as exc:
            return jsonify({"ok": False, "message": str(exc)}), 400

        with state_lock:
            monitor.suppress_for(5.0)
            runtime_state["latest_detection"] = None
            runtime_state["contained"] = False
            _record_telemetry_point(score=0)

        return jsonify(
            {
                "ok": True,
                "files_restored": summary.files_processed,
                "notes_removed": summary.ransom_notes_dropped,
                "message": (
                    f"Restored {summary.files_processed} file(s) byte-for-byte, "
                    f"removed {summary.ransom_notes_dropped} ransom note(s), and unlocked ./sandbox."
                ),
            }
        )

    @app.post("/api/reset")
    def api_reset():
        with state_lock:
            _terminate_active_sim()
            monitor.suppress_for(5.0)
            mark_restore_suppression(SANDBOX_DIR, seconds=5.0)

        LocalResponder().unlock_folder(SANDBOX_DIR)
        # Preserve SANDBOX_DIR itself so Windows watchdog keeps its directory watch handle intact
        if SANDBOX_DIR.exists():
            for child in list(SANDBOX_DIR.iterdir()):
                try:
                    if child.is_dir():
                        shutil.rmtree(child, ignore_errors=True)
                    else:
                        child.unlink(missing_ok=True)
                except OSError:
                    pass
        if BACKUP_DIR.exists():
            shutil.rmtree(BACKUP_DIR, ignore_errors=True)
        created = init_sandbox(SANDBOX_DIR, SANDBOX_DIR, num_files=24)

        with state_lock:
            monitor.suppress_for(5.0)
            runtime_state["latest_detection"] = None
            runtime_state["contained"] = False
            _record_telemetry_point(score=0)

        return jsonify(
            {
                "ok": True,
                "sandbox_file_count": created,
                "message": f"Sandbox wiped and re-created with {created} fresh dummy files.",
            }
        )

    return app


if __name__ == "__main__":
    host = os.getenv("SENTINEL_HOST", "127.0.0.1")
    port = int(os.getenv("SENTINEL_PORT", "5000"))
    flask_app = create_app(start_monitor=True)
    print(f"[sentinel] Dashboard ready at http://{host}:{port}")
    flask_app.run(host=host, port=port, debug=False, use_reloader=False, threaded=True)
