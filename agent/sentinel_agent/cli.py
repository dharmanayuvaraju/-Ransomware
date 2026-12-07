"""CLI entrypoint for the Sentinel Endpoint Agent and Safe Simulator."""

import argparse
import logging
from pathlib import Path
import sys
import time

from sentinel_agent.client import SentinelServerClient
from sentinel_agent.config import AgentSettings
from sentinel_agent.detector import TwoLayerDetector
from sentinel_agent.process_tracker import stop_process_by_pid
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


def cmd_run(args: argparse.Namespace, settings: AgentSettings) -> int:
    if args.server_url:
        settings.server_url = args.server_url
    if args.watch_path:
        settings.watch_path = Path(args.watch_path)
    if args.api_key:
        settings.agent_api_key = args.api_key

    client = SentinelServerClient(settings)
    if args.enrollment_key and not client.api_key:
        for attempt in range(1, 11):
            try:
                client.enroll(args.enrollment_key, hostname=args.hostname)
                break
            except Exception as exc:
                logger.warning("Enrollment attempt %d/10 failed (%s); retrying in 2s...", attempt, exc)
                time.sleep(2.0)

    if "sandbox" in settings.watch_path.name.lower() and not (settings.watch_path / ".sentinel_sandbox").exists():
        init_sandbox(settings.watch_path, settings.sandbox_root)

    for attempt in range(1, 6):
        if client.sync_model():
            break
        logger.info("Waiting for server model artifact (attempt %d/5)...", attempt)
        time.sleep(2.0)

    detector = TwoLayerDetector(
        model_path=settings.model_path,
        rule_rename_threshold=settings.rule_rename_threshold,
        rule_entropy_threshold=settings.rule_entropy_threshold,
        rule_ext_change_threshold=settings.rule_ext_change_threshold,
        rule_events_threshold=settings.rule_events_threshold,
        ml_threshold=settings.ml_threshold,
    )

    def on_detection(result, report) -> None:
        proc_desc = (
            f"{result.features.process_name} (PID {result.features.process_pid})"
            if result.features and result.features.process_pid
            else "unknown"
        )
        logger.error(
            "RANSOMWARE DETECTED! risk=%s (%d) layer=%s process=%s ml_prob=%.3f",
            result.risk_level,
            result.risk_score,
            result.detection_layer,
            proc_desc,
            result.ml_probability,
        )
        client.send_telemetry(result, report)

    def on_telemetry(result) -> None:
        client.send_telemetry(result, None)

    def on_heartbeat() -> None:
        client.send_heartbeat("online")

    def on_poll_commands() -> None:
        for cmd in client.poll_commands():
            if cmd.get("command_type") == "stop_process" and cmd.get("target_pid"):
                pid = int(cmd["target_pid"])
                ok, msg = stop_process_by_pid(pid, expected_name=cmd.get("target_process_name"))
                logger.warning("Executed remote stop_process (PID=%d): ok=%s msg=%s", pid, ok, msg)
                client.ack_command(cmd["id"], ok, msg)

    monitor = EndpointMonitor(
        settings=settings,
        detector=detector,
        on_detection=on_detection,
        on_telemetry=on_telemetry,
        on_heartbeat=on_heartbeat,
        on_poll_commands=on_poll_commands,
    )
    client.send_heartbeat("online")
    logger.info("Sentinel Endpoint Agent active (server=%s)", client.base_url)
    try:
        monitor.run_forever()
    except KeyboardInterrupt:
        logger.info("Shutting down Sentinel Endpoint Agent...")
    finally:
        monitor.stop()
        client.close()
    return 0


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
        print(f"Sandbox restored cleanly: {summary}")
        return 0
    except SandboxSafetyError as exc:
        print(f"BLOCKED BY SANDBOX GUARD: {exc}", file=sys.stderr)
        return 2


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
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
