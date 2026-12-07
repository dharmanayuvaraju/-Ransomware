"""CLI entrypoint for the Sentinel Endpoint Agent and Safe Simulator."""

import argparse
import logging
from pathlib import Path
import sys
import time

from sentinel_agent.client import SentinelServerClient
from sentinel_agent.config import AgentSettings
from sentinel_agent.detector import TwoLayerDetector
from sentinel_agent.event_store import EventStore
from sentinel_agent.popup import show_alert_popup
from sentinel_agent.process_tracker import stop_process_by_pid
from sentinel_agent.responder import LocalResponder
from sentinel_agent.simulator import (
    SandboxSafetyError,
    init_sandbox,
    restore_sandbox,
    run_attack_simulation,
    simulate_normal_activity,
)
from sentinel_agent.watcher import EndpointMonitor

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
)
logger = logging.getLogger("sentinel.agent")


def cmd_enroll(args: argparse.Namespace, settings: AgentSettings) -> int:
    if args.server_url:
        settings.server_url = args.server_url
    if args.watch_path:
        settings.watch_path = Path(args.watch_path)

    client = SentinelServerClient(settings)
    try:
        data = client.enroll(args.key, hostname=args.hostname)
        print(f"Enrolled successfully: agent_id={data['agent_id']} hostname={data['hostname']}")
        client.sync_model()
        return 0
    finally:
        client.close()


def run_agent_loop(
    settings: AgentSettings,
    *,
    enrollment_key: str = "",
    hostname: str = None,
    stop_event=None,
    on_ready=None,
) -> int:
    """Start the endpoint agent monitoring loop (reusable by CLI and run_demo.py)."""
    client = SentinelServerClient(settings)
    event_store = EventStore(settings.events_db_path)

    if enrollment_key and not client.api_key:
        for attempt in range(1, 11):
            try:
                client.enroll(enrollment_key, hostname=hostname)
                break
            except Exception as exc:
                logger.warning("Enrollment attempt %d/10 failed (%s); retrying in 2s...", attempt, exc)
                time.sleep(2.0)

    if "sandbox" in settings.watch_path.name.lower() and not (settings.watch_path / ".sentinel_sandbox").exists():
        init_sandbox(settings.watch_path, settings.sandbox_root)

    if not client.sync_model():
        raise RuntimeError(
            f"ML model artifact not available from server or local models/ directory (expected {settings.model_path}). "
            "Run: python server/train_model.py"
        )

    detector = TwoLayerDetector(
        model_path=settings.model_path,
        rule_rename_threshold=settings.rule_rename_threshold,
        rule_entropy_threshold=settings.rule_entropy_threshold,
        rule_ext_change_threshold=settings.rule_ext_change_threshold,
        rule_events_threshold=settings.rule_events_threshold,
        ml_threshold=settings.ml_threshold,
    )
    if detector.model is None:
        raise RuntimeError(f"Failed to load Random Forest model from {settings.model_path}; refusing to run without ML.")

    logger.info("Active ML model version: %s (%s)", detector.model_version, settings.model_path)

    def on_detection(result, report) -> None:
        proc_name = result.features.process_name if result.features else None
        proc_pid = result.features.process_pid if result.features else None
        proc_desc = f"{proc_name} (PID {proc_pid})" if proc_name and proc_pid else "unknown"
        logger.error(
            "RANSOMWARE DETECTED! risk=%s (%d) layer=%s model=%s process=%s ml_prob=%.3f",
            result.risk_level,
            result.risk_score,
            result.detection_layer,
            detector.model_version,
            proc_desc,
            result.ml_probability,
        )
        actions_summary = "; ".join(report.actions_taken) if report else "alert_only"
        event_store.log_event(
            risk_level=result.risk_level,
            score=result.risk_score,
            layer=result.detection_layer,
            process_name=proc_name,
            pid=proc_pid,
            reasons=result.rule_reasons,
            features=result.features.to_dict() if result.features else {},
            action_taken=actions_summary,
        )
        if result.risk_level == "High" and settings.enable_popup:
            show_alert_popup(
                risk_level=result.risk_level,
                score=result.risk_score,
                layer=result.detection_layer,
                process_name=proc_name,
                pid=proc_pid,
                reasons=result.rule_reasons,
                watch_path=settings.watch_path,
                backup_path=settings.backup_path,
                on_action=lambda act: event_store.log_event(
                    risk_level=result.risk_level,
                    score=result.risk_score,
                    layer=result.detection_layer,
                    process_name=proc_name,
                    pid=proc_pid,
                    reasons=result.rule_reasons,
                    features={},
                    action_taken=act,
                ),
            )
        client.send_telemetry(result, report)

    def on_telemetry(result) -> None:
        client.send_telemetry(result, None)

    def on_heartbeat() -> None:
        client.send_heartbeat("online", model_version=detector.model_version)

    def on_poll_commands() -> None:
        for cmd in client.poll_commands():
            ctype = cmd.get("command_type")
            if ctype == "stop_process" and cmd.get("target_pid"):
                pid = int(cmd["target_pid"])
                ok, msg = stop_process_by_pid(pid, expected_name=cmd.get("target_process_name"))
                logger.warning("Executed remote stop_process (PID=%d): ok=%s msg=%s", pid, ok, msg)
                event_store.log_event(
                    risk_level="High",
                    score=100,
                    layer="response",
                    process_name=cmd.get("target_process_name"),
                    pid=pid,
                    reasons=["Remote operator Stop Process"],
                    features={},
                    action_taken=msg,
                )
                client.ack_command(cmd["id"], ok, msg)
            elif ctype == "backup_now":
                dest_dir, copied, errs = LocalResponder().backup_untouched_files(
                    settings.watch_path, settings.backup_path
                )
                ok = len(errs) == 0
                msg = f"Backup completed: {copied} untouched file(s) saved to {dest_dir}"
                event_store.log_event(
                    risk_level="Medium",
                    score=50,
                    layer="response",
                    process_name="local_backup",
                    pid=None,
                    reasons=["Remote operator Backup Now"],
                    features={},
                    action_taken=msg,
                )
                client.ack_command(cmd["id"], ok, msg)
            elif ctype == "restore_sandbox":
                try:
                    summary = restore_sandbox(settings.watch_path, settings.sandbox_root)
                    msg = f"Restored {summary.files_processed} file(s) and removed {summary.ransom_notes_dropped} ransom note(s)"
                    ok = True
                except Exception as exc:
                    msg = f"Sandbox restore failed: {exc}"
                    ok = False
                event_store.log_event(
                    risk_level="Low",
                    score=0,
                    layer="response",
                    process_name="sandbox_restore",
                    pid=None,
                    reasons=["Remote operator Restore Sandbox"],
                    features={},
                    action_taken=msg,
                )
                client.ack_command(cmd["id"], ok, msg)

    monitor = EndpointMonitor(
        settings=settings,
        detector=detector,
        on_detection=on_detection,
        on_telemetry=on_telemetry,
        on_heartbeat=on_heartbeat,
        on_poll_commands=on_poll_commands,
    )
    client.send_heartbeat("online", model_version=detector.model_version)
    logger.info("Sentinel Endpoint Agent active (server=%s, model=%s)", client.base_url, detector.model_version)
    monitor.start()
    if on_ready is not None:
        on_ready()
    try:
        while True:
            if stop_event is not None and stop_event.is_set():
                break
            monitor.step()
            time.sleep(settings.telemetry_interval_seconds)
    except KeyboardInterrupt:
        logger.info("Shutting down Sentinel Endpoint Agent...")
    finally:
        monitor.stop()
        client.close()
    return 0


def cmd_run(args: argparse.Namespace, settings: AgentSettings) -> int:
    if args.server_url:
        settings.server_url = args.server_url
    if args.watch_path:
        settings.watch_path = Path(args.watch_path)
    if args.api_key:
        settings.agent_api_key = args.api_key
    return run_agent_loop(
        settings,
        enrollment_key=args.enrollment_key or "",
        hostname=args.hostname,
    )


def cmd_init_sandbox(args: argparse.Namespace, settings: AgentSettings) -> int:
    target = Path(args.path) if args.path else settings.sandbox_root
    created = init_sandbox(target, settings.sandbox_root, num_files=args.files)
    print(f"Initialized sandbox at {target.resolve()} ({created} new files created)")
    return 0


def cmd_simulate(args: argparse.Namespace, settings: AgentSettings) -> int:
    target = Path(args.path) if args.path else settings.sandbox_root
    try:
        if args.mode == "normal":
            summary = simulate_normal_activity(
                target,
                settings.sandbox_root,
                cycles=args.cycles,
                delay_seconds=args.delay_seconds,
            )
            print(f"Normal activity complete: {summary}")
        else:
            summary = run_attack_simulation(
                target,
                settings.sandbox_root,
                delay_ms=args.delay_ms,
                max_files=args.max_files,
                extension_mode=args.ext,
                hold_seconds=args.hold_seconds,
            )
            print(f"Safe attack simulation complete: {summary}")
        return 0
    except SandboxSafetyError as exc:
        print(f"BLOCKED BY SANDBOX GUARD: {exc}", file=sys.stderr)
        return 2


def cmd_restore(args: argparse.Namespace, settings: AgentSettings) -> int:
    target = Path(args.path) if args.path else settings.sandbox_root
    try:
        summary = restore_sandbox(target, settings.sandbox_root)
        EventStore(settings.events_db_path).log_event(
            risk_level="Low",
            score=0,
            layer="response",
            process_name="cli_restore",
            pid=None,
            reasons=["Manual CLI restore"],
            features={},
            action_taken=f"Restored {summary.files_processed} file(s)",
        )
        print(f"Sandbox restored cleanly: {summary}")
        return 0
    except SandboxSafetyError as exc:
        print(f"BLOCKED BY SANDBOX GUARD: {exc}", file=sys.stderr)
        return 2


def cmd_events(args: argparse.Namespace, settings: AgentSettings) -> int:
    store = EventStore(settings.events_db_path)
    rows = store.get_recent_events(limit=args.last)
    if not rows:
        print(f"No events recorded yet in {settings.events_db_path}")
        return 0
    print(f"{'ID':<4} {'Timestamp':<26} {'Risk':<7} {'Score':<5} {'Layer':<8} {'Process (PID)':<22} {'Action'}")
    print("-" * 105)
    for r in rows:
        proc = f"{r['process_name'] or '-'} ({r['pid'] or '-'})"
        print(
            f"{r['id']:<4} {r['ts'][:25]:<26} {r['risk_level']:<7} {r['score']:<5} "
            f"{r['layer']:<8} {proc[:21]:<22} {r['action_taken']}"
        )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="sentinel-agent", description="Sentinel Endpoint Security Agent")
    sub = parser.add_subparsers(dest="command", required=True)

    p_enroll = sub.add_parser("enroll", help="Enroll this endpoint using an org enrollment key")
    p_enroll.add_argument("--key", required=True, help="Organization enrollment key")
    p_enroll.add_argument("--server-url", default=None)
    p_enroll.add_argument("--watch-path", default=None)
    p_enroll.add_argument("--hostname", default=None)

    p_run = sub.add_parser("run", help="Run the endpoint monitoring daemon")
    p_run.add_argument("--server-url", default=None)
    p_run.add_argument("--watch-path", default=None)
    p_run.add_argument("--api-key", default=None)
    p_run.add_argument("--enrollment-key", default=None)
    p_run.add_argument("--hostname", default=None)

    p_init = sub.add_parser("init-sandbox", help="Populate the safe simulation sandbox folder")
    p_init.add_argument("--path", default=None)
    p_init.add_argument("--files", type=int, default=24)

    p_sim = sub.add_parser("simulate", help="Run safe ransomware or normal activity inside the sandbox")
    p_sim.add_argument("--mode", choices=["attack", "normal"], default="attack")
    p_sim.add_argument("--path", default=None)
    p_sim.add_argument("--delay-ms", type=int, default=35)
    p_sim.add_argument("--max-files", type=int, default=None)
    p_sim.add_argument("--ext", choices=["mixed", "locked", "encrypted"], default="mixed")
    p_sim.add_argument("--hold-seconds", type=float, default=0.0)
    p_sim.add_argument("--cycles", type=int, default=6)
    p_sim.add_argument("--delay-seconds", type=float, default=0.8)

    p_res = sub.add_parser("restore", help="Unlock containment and restore simulated files")
    p_res.add_argument("--path", default=None)

    p_evt = sub.add_parser("events", help="Inspect endpoint SQLite event log")
    p_evt.add_argument("--last", type=int, default=20)

    return parser


def main(argv=None) -> int:
    settings = AgentSettings()
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "enroll":
        return cmd_enroll(args, settings)
    if args.command == "run":
        return cmd_run(args, settings)
    if args.command == "init-sandbox":
        return cmd_init_sandbox(args, settings)
    if args.command == "simulate":
        return cmd_simulate(args, settings)
    if args.command == "restore":
        return cmd_restore(args, settings)
    if args.command == "events":
        return cmd_events(args, settings)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
