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
