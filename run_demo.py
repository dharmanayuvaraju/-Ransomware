"""One-command local launcher for Sentinel — Ransomware Early-Warning Platform.

Prepares ML model artifacts (into an untracked .sentinel/models directory if
models/model.pkl is absent so git working tree remains clean), builds the SOC
dashboard if missing, seeds SQLite, starts FastAPI, enrolls and starts the
Endpoint Agent against ./sandbox, and prints the live dashboard URL.
"""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import threading
import time

import httpx
import uvicorn

REPO_ROOT = Path(__file__).resolve().parent
SERVER_DIR = REPO_ROOT / "server"
AGENT_DIR = REPO_ROOT / "agent"
DASHBOARD_DIR = REPO_ROOT / "dashboard"

for p in (str(SERVER_DIR), str(AGENT_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)


def ensure_model_artifacts() -> Path:
    """Return active model directory without modifying tracked files in git."""
    committed_dir = REPO_ROOT / "models"
    if (committed_dir / "model.pkl").is_file() and (committed_dir / "metrics.json").is_file():
        return committed_dir

    runtime_dir = REPO_ROOT / ".sentinel" / "models"
    if not (runtime_dir / "model.pkl").is_file() or not (runtime_dir / "metrics.json").is_file():
        print("[sentinel] Training Random Forest model into untracked .sentinel/models ...")
        from train_model import train_and_export

        train_and_export(runtime_dir)
    return runtime_dir


def ensure_dashboard_build() -> None:
    index_html = DASHBOARD_DIR / "dist" / "index.html"
    if index_html.is_file():
        return
    npm_cmd = shutil.which("npm.cmd") or shutil.which("npm")
    if not npm_cmd:
        print("[sentinel] Warning: npm not found on PATH; dashboard UI will not be built.")
        return
    print("[sentinel] Building React SOC dashboard (dashboard/dist missing)...")
    subprocess.run([npm_cmd, "ci"], cwd=str(DASHBOARD_DIR), check=True)
    subprocess.run([npm_cmd, "run", "build"], cwd=str(DASHBOARD_DIR), check=True)


def wait_for_server(base_url: str, timeout_s: float = 20.0) -> bool:
    deadline = time.monotonic() + timeout_s
    with httpx.Client(trust_env=False, timeout=1.5) as client:
        while time.monotonic() < deadline:
            try:
                resp = client.get(f"{base_url}/health")
                if resp.status_code == 200:
                    return True
            except Exception:
                pass
            time.sleep(0.25)
    return False


def main() -> int:
    model_dir = ensure_model_artifacts()
    db_path = REPO_ROOT / "sentinel.db"
    sandbox_dir = REPO_ROOT / "sandbox"
    backup_dir = REPO_ROOT / ".sentinel_backup"
    agent_state_dir = AGENT_DIR / ".sentinel"

    ensure_dashboard_build()

    os.environ.setdefault("SENTINEL_DATABASE_URL", f"sqlite:///{db_path.as_posix()}")
    os.environ.setdefault("SENTINEL_MODEL_DIR", str(model_dir))
    os.environ.setdefault("SENTINEL_STATIC_DIR", str(DASHBOARD_DIR / "dist"))
    os.environ.setdefault("SENTINEL_SEED_DEMO", "true")
    os.environ.setdefault("SENTINEL_DEMO_ENROLLMENT_KEY", "snl_enroll_demo_acme_2026")

    from sentinel_server.config import get_settings
    get_settings.cache_clear()
    settings = get_settings()

    from seed import seed_demo_data
    seed_demo_data()

    from sentinel_server.main import create_app
    app = create_app()

    port = int(os.environ.get("SENTINEL_PORT", str(settings.port)))
    uv_config = uvicorn.Config(app, host="0.0.0.0", port=port, log_level="warning")
    uv_server = uvicorn.Server(uv_config)
    server_thread = threading.Thread(target=uv_server.run, daemon=True, name="sentinel-server")
    server_thread.start()

    base_url = f"http://localhost:{port}"
    if not wait_for_server(base_url):
        print("[sentinel] Error: Cloud server failed to become healthy.", file=sys.stderr)
        return 1

    from sentinel_agent.cli import run_agent_loop
    from sentinel_agent.config import AgentSettings
    from sentinel_agent.simulator import init_sandbox

    init_sandbox(sandbox_dir, sandbox_dir, num_files=24)

    state_file = agent_state_dir / "agent_state.json"
    agent_settings = AgentSettings(
        server_url=base_url,
        state_file=state_file,
        watch_path=sandbox_dir,
        sandbox_root=sandbox_dir,
        backup_path=backup_dir,
        model_path=agent_state_dir / "model.pkl",
        events_db_path=agent_state_dir / "events.db",
    )

    if state_file.exists():
        try:
            saved = json.loads(state_file.read_text(encoding="utf-8"))
            with httpx.Client(trust_env=False, timeout=2.0) as hc:
                chk = hc.post(
                    f"{base_url}/api/v1/agents/heartbeat",
                    headers={"X-Agent-API-Key": saved.get("api_key", "")},
                    json={"status": "online"},
                )
                if chk.status_code != 200:
                    state_file.unlink()
        except Exception:
            state_file.unlink(missing_ok=True)

    stop_event = threading.Event()
    ready_event = threading.Event()
    agent_thread = threading.Thread(
        target=run_agent_loop,
        args=(agent_settings,),
        kwargs={
            "enrollment_key": settings.demo_enrollment_key,
            "hostname": "sentinel-local-demo",
            "stop_event": stop_event,
            "on_ready": ready_event.set,
        },
        daemon=True,
        name="sentinel-agent",
    )
    agent_thread.start()
    ready_event.wait(timeout=20.0)

    print("\n" + "=" * 72)
    print("  SENTINEL — Ransomware Early-Warning Platform is RUNNING")
    print("=" * 72)
    print(f"  SOC Dashboard URL : {base_url}")
    print(f"  Swagger API Docs  : {base_url}/docs")
    print(f"  Demo Credentials  : {settings.demo_owner_email} / {settings.demo_owner_password}")
    print(f"  Watched Sandbox   : {sandbox_dir}")
    print(f"  Local Event DB    : {agent_state_dir / 'events.db'}")
    print("-" * 72)
    print("  Try the live 60-second demo from the repo root in another terminal:")
    print("    1) Normal activity : python sentinel.py simulate --mode normal --path sandbox --cycles 4")
    print("    2) Safe attack     : python sentinel.py simulate --mode attack --path sandbox --hold-seconds 25")
    print("    3) View local log  : python sentinel.py events --last 20")
    print("    4) Restore sandbox : python sentinel.py restore --path sandbox")
    print("  Press Ctrl+C to stop.")
    print("=" * 72 + "\n", flush=True)

    try:
        while server_thread.is_alive():
            time.sleep(0.5)
    except KeyboardInterrupt:
        print("\n[sentinel] Shutting down...")
    finally:
        stop_event.set()
        uv_server.should_exit = True
        agent_thread.join(timeout=3.0)
        server_thread.join(timeout=3.0)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
