"""Tests for endpoint SQLite EventStore, CLI events command, and local model fallback."""

import logging
import sqlite3

from sentinel_agent.cli import main as cli_main
from sentinel_agent.client import SentinelServerClient
from sentinel_agent.config import AgentSettings
from sentinel_agent.event_store import EventStore


def test_sqlite_event_store_and_cli_events(tmp_path, capsys, monkeypatch):
    db_path = tmp_path / ".sentinel" / "events.db"
    store = EventStore(db_path)
    row_id = store.log_event(
        risk_level="High",
        score=94,
        layer="both",
        process_name="python.exe",
        pid=4321,
        reasons=["Rapid renames + high entropy", "Ransom note drop detected"],
        features={"events_per_sec": 12.0, "avg_entropy": 7.88},
        action_taken="Locked folder read-only; backed up 10 files",
    )
    assert row_id == 1

    # Verify raw SQLite table schema matches spec
    with sqlite3.connect(str(db_path)) as conn:
        cols = [r[1] for r in conn.execute("PRAGMA table_info(events)").fetchall()]
    assert cols == [
        "id",
        "ts",
        "risk_level",
        "score",
        "layer",
        "process_name",
        "pid",
        "reasons",
        "features_json",
        "action_taken",
    ]

    monkeypatch.setenv("SENTINEL_EVENTS_DB_PATH", str(db_path))
    rc = cli_main(["events", "--last", "20"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "python.exe" in out
    assert "High" in out


def test_agent_model_fallback_logs_using_local_model(tmp_path, caplog):
    local_model = tmp_path / "models" / "model.pkl"
    local_model.parent.mkdir(parents=True, exist_ok=True)
    local_model.write_bytes(b"dummy-pkl-bytes")

    dest_model = tmp_path / "agent_state" / "model.pkl"
    settings = AgentSettings(
        server_url="http://localhost:59999",  # unreachable server
        state_file=tmp_path / "agent_state" / "agent_state.json",
        model_path=dest_model,
    )

    client = SentinelServerClient(settings)
    try:
        # Run from tmp_path so Path("models/model.pkl") resolves to local_model
        import os
        prev_cwd = os.getcwd()
        os.chdir(tmp_path)
        try:
            with caplog.at_level(logging.INFO):
                ok = client.sync_model()
        finally:
            os.chdir(prev_cwd)

        assert ok is True
        assert dest_model.read_bytes() == b"dummy-pkl-bytes"
        assert "using local model" in caplog.text.lower()
    finally:
        client.close()


def test_restore_causes_no_new_event_in_events_db(tmp_path):
    import time
    from sentinel_agent.detector import TwoLayerDetector
    from sentinel_agent.simulator import init_sandbox, restore_sandbox, run_attack_simulation
    from sentinel_agent.watcher import EndpointMonitor

    sandbox = tmp_path / "sandbox"
    backup = tmp_path / "backup"
    db_path = tmp_path / ".sentinel" / "events.db"
    init_sandbox(sandbox, sandbox, num_files=8)

    # First encrypt files while monitor is stopped
    run_attack_simulation(sandbox, sandbox, delay_ms=0, extension_mode="mixed")

    store = EventStore(db_path)
    assert len(store.get_recent_events(limit=20)) == 0

    settings = AgentSettings(
        watch_path=sandbox,
        backup_path=backup,
        sandbox_root=sandbox,
        events_db_path=db_path,
        enable_popup=False,
        response_enabled=False,
        telemetry_interval_seconds=0.25,
    )
    detector = TwoLayerDetector(model_path=None)
    monitor = EndpointMonitor(
        settings=settings,
        detector=detector,
        on_detection=lambda res, rep: store.log_event(
            risk_level=res.risk_level,
            score=res.risk_score,
            layer=res.detection_layer,
            process_name="test",
            pid=None,
            reasons=res.rule_reasons,
            features={},
            action_taken="detection",
        ),
    )
    monitor.start()
    try:
        # Execute restore while watchdog is actively watching
        restore_sandbox(sandbox, sandbox, suppress_seconds=5.0)
        for _ in range(5):
            monitor.step()
            time.sleep(0.1)
    finally:
        monitor.stop()

    assert len(store.get_recent_events(limit=20)) == 0
