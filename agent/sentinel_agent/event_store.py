"""Local SQLite event log for endpoint detections and containment actions."""

from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
import threading
from typing import Any, Dict, List, Optional


class EventStore:
    """Thread-safe SQLite audit store writing detections & actions even when offline."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts TEXT NOT NULL,
                    risk_level TEXT NOT NULL,
                    score INTEGER NOT NULL,
                    layer TEXT NOT NULL,
                    process_name TEXT,
                    pid INTEGER,
                    reasons TEXT NOT NULL,
                    features_json TEXT NOT NULL,
                    action_taken TEXT NOT NULL
                )
                """
            )
            conn.commit()

    def log_event(
        self,
        *,
        risk_level: str,
        score: int,
        layer: str,
        process_name: Optional[str],
        pid: Optional[int],
        reasons: List[str],
        features: Dict[str, Any],
        action_taken: str,
        ts: Optional[str] = None,
    ) -> int:
        """Persist a detection or containment action row to SQLite and return its row id."""
        timestamp = ts or datetime.now(timezone.utc).isoformat()
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO events (
                    ts, risk_level, score, layer, process_name, pid,
                    reasons, features_json, action_taken
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    timestamp,
                    risk_level,
                    int(score),
                    layer,
                    process_name,
                    pid,
                    json.dumps(reasons),
                    json.dumps(features),
                    action_taken,
                ),
            )
            conn.commit()
            return int(cur.lastrowid)

    def get_recent_events(self, limit: int = 20) -> List[Dict[str, Any]]:
        """Return the most recent ``limit`` events ordered newest first."""
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT id, ts, risk_level, score, layer, process_name, pid, reasons, features_json, action_taken "
                "FROM events ORDER BY id DESC LIMIT ?",
                (max(1, int(limit)),),
            ).fetchall()
        results: List[Dict[str, Any]] = []
        for row in rows:
            results.append(
                {
                    "id": row["id"],
                    "ts": row["ts"],
                    "risk_level": row["risk_level"],
                    "score": row["score"],
                    "layer": row["layer"],
                    "process_name": row["process_name"],
                    "pid": row["pid"],
                    "reasons": json.loads(row["reasons"] or "[]"),
                    "features": json.loads(row["features_json"] or "{}"),
                    "action_taken": row["action_taken"],
                }
            )
        return results
