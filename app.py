"""Sentinel — Ransomware Early-Warning & Response Platform (Flask Factory)."""

import argparse
import json
import logging
from pathlib import Path
import sys
from typing import Optional

_REPO_ROOT = Path(__file__).resolve().parent
_AGENT_DIR = _REPO_ROOT / "agent"
if str(_AGENT_DIR) not in sys.path:
    sys.path.insert(0, str(_AGENT_DIR))

from flask import (
    Flask,
    Response,
    jsonify,
    make_response,
    render_template,
    request,
    send_from_directory,
)

from config import SentinelConfig
from services.assistant import ask_sentinel
from services.monitor import SentinelService
from services.reports import generate_incident_pdf

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
)
logger = logging.getLogger("sentinel.app")


def create_app(
    config: Optional[SentinelConfig] = None,
    *,
    start_monitor: bool = True,
) -> Flask:
    """Create and configure the Sentinel Flask application."""
    cfg = config or SentinelConfig.from_env(Path(__file__).resolve().parent)
    app = Flask(
        __name__,
        template_folder=str(cfg.repo_root / "templates"),
        static_folder=str(cfg.repo_root / "static"),
    )
    app.config["JSON_SORT_KEYS"] = False

    service = SentinelService(cfg, start_monitor=start_monitor)
    app.extensions["sentinel_config"] = cfg
    app.extensions["sentinel_service"] = service

    @app.after_request
    def _disable_cache(response):
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
        response.headers["Pragma"] = "no-cache"
        response.headers["Expires"] = "0"
        return response

    @app.route("/")
    def index():
        return render_template("index.html")

    @app.route("/models/<path:filename>")
    def serve_model_asset(filename: str):
        return send_from_directory(cfg.models_dir, filename)

    @app.route("/api/health", methods=["GET"])
    def api_health():
        status = service.get_status()
        return jsonify(
            {
                "status": "ok",
                "watching": status["watching"],
                "monitoring": status["monitoring"],
                "model_version": status["model_version"],
                "uptime_seconds": status["uptime_seconds"],
                "sandbox_ready": status["snapshot_file_count"] > 0 or status["protected_file_count"] > 0,
            }
        )

    @app.route("/api/status", methods=["GET"])
    def api_status():
        return jsonify(service.get_status())

    @app.route("/api/telemetry", methods=["GET"])
    def api_telemetry():
        return jsonify(service.get_telemetry())

    @app.route("/api/activity", methods=["GET"])
    def api_activity():
        limit = request.args.get("limit", default=8, type=int)
        limit = max(1, min(limit, 50))
        return jsonify(service.get_recent_activity(limit=limit))

    @app.route("/api/events", methods=["GET"])
    def api_events():
        limit = request.args.get("limit", default=40, type=int)
        limit = max(1, min(limit, 200))
        return jsonify(service.get_events(limit=limit))

    @app.route("/api/metrics", methods=["GET"])
    def api_metrics():
        metrics_path = cfg.models_dir / "metrics.json"
        if not metrics_path.is_file():
            return jsonify({"error": "Model metrics not found."}), 404
        return jsonify(json.loads(metrics_path.read_text(encoding="utf-8")))

    @app.route("/api/incidents", methods=["GET"])
    def api_incidents():
        limit = request.args.get("limit", default=50, type=int)
        limit = max(1, min(limit, 200))
        return jsonify({"incidents": service.incidents.list_incidents(limit=limit)})

    @app.route("/api/incidents/<incident_id>/report.pdf", methods=["GET"])
    def api_incident_report_pdf(incident_id: str):
        incident = service.incidents.get_incident(incident_id)
        if incident is None:
            return jsonify({"ok": False, "error": f"Incident {incident_id} not found."}), 404

        pdf_bytes = generate_incident_pdf(incident)
        response = make_response(
            Response(pdf_bytes, status=200, mimetype="application/pdf")
        )
        safe_id = "".join(ch for ch in incident_id if ch.isalnum() or ch in ("-", "_")) or "report"
        response.headers["Content-Disposition"] = (
            f'attachment; filename="sentinel-incident-{safe_id}.pdf"'
        )
        response.headers["Content-Length"] = str(len(pdf_bytes))
        return response

    @app.route("/api/assistant", methods=["POST"])
    def api_assistant():
        payload = request.get_json(silent=True) or {}
        question = str(payload.get("question", "")).strip()
        if not question:
            return jsonify({"ok": False, "error": "Enter a question for Sentinel."}), 400

        status = service.get_status()
        events = service.get_events(limit=25)
        incidents = service.incidents.list_incidents(limit=10)
        result = ask_sentinel(
            question,
            config=cfg,
            status=status,
            latest_detection=status.get("latest_detection"),
            events=events,
            incidents=incidents,
            honeypots=status.get("honeypots"),
        )
        return jsonify(result)

    @app.route("/api/simulate", methods=["POST"])
    def api_simulate():
        _, code, payload = service.start_attack_simulation()
        return jsonify(payload), code

    @app.route("/api/normal", methods=["POST"])
    def api_normal():
        _, code, payload = service.start_normal_activity()
        return jsonify(payload), code

    @app.route("/api/kill", methods=["POST"])
    def api_kill():
        payload = request.get_json(silent=True) or {}
        requested_pid = payload.get("pid")
        if requested_pid is not None:
            try:
                requested_pid = int(requested_pid)
            except (TypeError, ValueError):
                return jsonify({"ok": False, "message": "Invalid PID value."}), 400
        _, code, result = service.kill_attributed_process(requested_pid=requested_pid)
        return jsonify(result), code

    @app.route("/api/restore", methods=["POST"])
    def api_restore():
        _, code, payload = service.restore_files()
        return jsonify(payload), code

    @app.route("/api/reset", methods=["POST"])
    def api_reset():
        _, code, payload = service.reset_sandbox()
        return jsonify(payload), code

    return app


def main(argv=None) -> int:
    """CLI entry point supporting --host and --port overrides."""
    cfg = SentinelConfig.from_env(Path(__file__).resolve().parent)
    parser = argparse.ArgumentParser(description="Sentinel Ransomware Early-Warning Platform")
    parser.add_argument("--host", default=cfg.host, help=f"Bind host (default: {cfg.host})")
    parser.add_argument("--port", type=int, default=cfg.port, help=f"Bind port (default: {cfg.port})")
    args = parser.parse_args(argv)

    app = create_app(cfg, start_monitor=True)
    logger.info("Sentinel console ready at http://%s:%d", args.host, args.port)
    print(f"\n  Sentinel incident room running at http://{args.host}:{args.port}\n", flush=True)
    app.run(host=args.host, port=args.port, debug=False, use_reloader=False, threaded=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
