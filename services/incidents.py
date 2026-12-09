"""SQLite-backed incident grouping, timeline milestones, and persistence."""

from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
import threading
import time
from typing import Any, Dict, List, Optional
import uuid

from config import score_to_risk_level

NORMAL_BASELINE: Dict[str, float] = {
    "events_per_sec": 0.8,
    "renames_per_sec": 0.0,
    "avg_entropy": 4.3,
    "new_file_rate": 0.2,
    "extension_change_rate": 0.0,
    "ransom_note_count": 0.0,
}


def _parse_iso_epoch(iso_str: str) -> float:
    try:
        dt = datetime.fromisoformat(iso_str.replace("Z", "+00:00"))
        return dt.timestamp()
    except ValueError:
        return time.time()


def format_incident_headline(
    *,
    honeypot_files: List[str],
    non_decoy_affected: int,
    process_name: Optional[str],
    pid: Optional[int],
    reasons: Optional[List[str]] = None,
    has_mass_activity: bool = False,
) -> str:
    """Build canonical Situation band / Event Log / Assistant wording."""
    proc_label = process_name if process_name and process_name != "unknown" else "unknown"
    proc_clause = f"Process {proc_label}, PID {pid}." if pid else f"Process {proc_label}."
    decoy_count = len(honeypot_files)
    affected = max(0, int(non_decoy_affected))
    wider_attack = bool(has_mass_activity or affected > 0)

    if decoy_count > 0 and wider_attack:
        return f"Mass encryption in progress. {affected} files affected, {decoy_count} of them decoys. {proc_clause}"
    if decoy_count == 1:
        return f"Decoy file touched: {honeypot_files[0]}. {proc_clause}"
    if decoy_count > 1:
        return f"Decoy files touched: {', '.join(honeypot_files)}. {proc_clause}"

    lead = (reasons[0] if reasons else "Mass encryption in progress").strip().rstrip(".")
    return f"{lead}. {affected} files affected. {proc_clause}"


class IncidentManager:
    """Persists and groups detections within a 60-second window into single incidents."""

    def __init__(self, db_path: Path, group_window_seconds: float = 60.0) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.group_window_seconds = float(group_window_seconds)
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
                CREATE TABLE IF NOT EXISTS incidents (
                    id TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    status TEXT NOT NULL,
                    first_anomaly_at TEXT NOT NULL,
                    detected_at TEXT NOT NULL,
                    contained_at TEXT,
                    process_stopped_at TEXT,
                    restored_at TEXT,
                    last_activity_at TEXT NOT NULL,
                    peak_score INTEGER NOT NULL,
                    risk_level TEXT NOT NULL,
                    layer TEXT NOT NULL,
                    process_name TEXT,
                    pid INTEGER,
                    reasons_json TEXT NOT NULL,
                    features_json TEXT NOT NULL,
                    baseline_json TEXT NOT NULL,
                    affected_files_json TEXT NOT NULL,
                    files_backed_up INTEGER NOT NULL DEFAULT 0,
                    files_restored INTEGER NOT NULL DEFAULT 0,
                    honeypot_touched INTEGER NOT NULL DEFAULT 0,
                    honeypot_files_json TEXT NOT NULL,
                    containment_actions_json TEXT NOT NULL,
                    telemetry_json TEXT NOT NULL,
                    recommended_steps_json TEXT NOT NULL
                )
                """
            )
            conn.commit()

    def _row_to_dict(self, row: sqlite3.Row) -> Dict[str, Any]:
        score = int(row["peak_score"])
        return {
            "id": row["id"],
            "title": row["title"],
            "status": row["status"],
            "first_anomaly_at": row["first_anomaly_at"],
            "detected_at": row["detected_at"],
            "contained_at": row["contained_at"],
            "process_stopped_at": row["process_stopped_at"],
            "restored_at": row["restored_at"],
            "last_activity_at": row["last_activity_at"],
            "peak_score": score,
            "risk_level": score_to_risk_level(score),
            "layer": row["layer"],
            "process_name": row["process_name"] or "unknown",
            "pid": row["pid"],
            "reasons": json.loads(row["reasons_json"] or "[]"),
            "features": json.loads(row["features_json"] or "{}"),
            "baseline": json.loads(row["baseline_json"] or "{}"),
            "affected_files": json.loads(row["affected_files_json"] or "[]"),
            "files_backed_up": int(row["files_backed_up"]),
            "files_restored": int(row["files_restored"]),
            "honeypot_touched": bool(row["honeypot_touched"]),
            "honeypot_files": json.loads(row["honeypot_files_json"] or "[]"),
            "containment_actions": json.loads(row["containment_actions_json"] or "[]"),
            "telemetry": json.loads(row["telemetry_json"] or "[]"),
            "recommended_steps": json.loads(row["recommended_steps_json"] or "[]"),
        }

    def record_detection(
        self,
        *,
        ts: str,
        first_anomaly_at: str,
        risk_score: int,
        layer: str,
        process_name: Optional[str],
        pid: Optional[int],
        reasons: List[str],
        features: Dict[str, Any],
        affected_files: List[str],
        files_backed_up: int,
        contained_at: Optional[str],
        containment_actions: List[str],
        honeypot_files: List[str],
        telemetry_snapshot: List[Dict[str, Any]],
        title_override: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Insert a new incident or group into an open/recent one detected within 60 seconds."""
        now_epoch = _parse_iso_epoch(ts)
        level = score_to_risk_level(risk_score)
        recommended = [
            "Verify the attributed process is stopped before unlocking the folder.",
            "Inspect Event Log entries and affected filenames to confirm blast radius.",
            "Trigger Restore files once the active writer is terminated.",
            "Rotate credentials if any decoy files in .vault were accessed.",
        ]

        with self._lock, self._connect() as conn:
            latest_row = conn.execute(
                "SELECT * FROM incidents ORDER BY detected_at DESC LIMIT 1"
            ).fetchone()

            if latest_row is not None and latest_row["status"] != "restored":
                last_ep = _parse_iso_epoch(latest_row["last_activity_at"])
                if (now_epoch - last_ep) <= self.group_window_seconds:
                    existing = self._row_to_dict(latest_row)
                    merged_reasons = list(dict.fromkeys(existing["reasons"] + reasons))
                    merged_files = list(dict.fromkeys(existing["affected_files"] + affected_files))[:80]
                    merged_actions = list(dict.fromkeys(existing["containment_actions"] + containment_actions))
                    merged_honeypots = list(dict.fromkeys(existing["honeypot_files"] + honeypot_files))
                    peak = max(existing["peak_score"], int(risk_score))
                    new_level = score_to_risk_level(peak)
                    new_layer = "both" if existing["layer"] != layer and existing["layer"] != "both" else layer
                    new_status = "contained" if (contained_at or existing["contained_at"]) else existing["status"]
                    new_contained = existing["contained_at"] or contained_at
                    new_proc = existing["process_name"] if existing["process_name"] != "unknown" else (process_name or "unknown")
                    new_pid = existing["pid"] or pid
                    hp_flag = 1 if (existing["honeypot_touched"] or bool(merged_honeypots)) else 0
                    merged_tel = (telemetry_snapshot or existing["telemetry"])[-60:]
                    new_title = title_override or existing["title"]

                    conn.execute(
                        """
                        UPDATE incidents SET
                            title = ?,
                            status = ?,
                            last_activity_at = ?,
                            contained_at = ?,
                            peak_score = ?,
                            risk_level = ?,
                            layer = ?,
                            process_name = ?,
                            pid = ?,
                            reasons_json = ?,
                            features_json = ?,
                            affected_files_json = ?,
                            files_backed_up = MAX(files_backed_up, ?),
                            honeypot_touched = ?,
                            honeypot_files_json = ?,
                            containment_actions_json = ?,
                            telemetry_json = ?
                        WHERE id = ?
                        """,
                        (
                            new_title,
                            new_status,
                            ts,
                            new_contained,
                            peak,
                            new_level,
                            new_layer,
                            new_proc,
                            new_pid,
                            json.dumps(merged_reasons),
                            json.dumps(features),
                            json.dumps(merged_files),
                            int(files_backed_up),
                            hp_flag,
                            json.dumps(merged_honeypots),
                            json.dumps(merged_actions),
                            json.dumps(merged_tel),
                            existing["id"],
                        ),
                    )
                    conn.commit()
                    row = conn.execute("SELECT * FROM incidents WHERE id = ?", (existing["id"],)).fetchone()
                    return self._row_to_dict(row)

            inc_id = f"INC-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:4].upper()}"
            proc_label = process_name or "unattributed process"
            if title_override:
                title = title_override
            elif honeypot_files:
                title = f"Canary decoy & encryption burst by {proc_label}"
            else:
                title = f"Ransomware behaviour detected from {proc_label}"
            status_val = "contained" if contained_at else "active"

            conn.execute(
                """
                INSERT INTO incidents (
                    id, title, status, first_anomaly_at, detected_at, contained_at,
                    process_stopped_at, restored_at, last_activity_at, peak_score, risk_level,
                    layer, process_name, pid, reasons_json, features_json, baseline_json,
                    affected_files_json, files_backed_up, files_restored, honeypot_touched,
                    honeypot_files_json, containment_actions_json, telemetry_json, recommended_steps_json
                ) VALUES (?, ?, ?, ?, ?, ?, NULL, NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?)
                """,
                (
                    inc_id,
                    title,
                    status_val,
                    first_anomaly_at,
                    ts,
                    contained_at,
                    ts,
                    int(risk_score),
                    level,
                    layer,
                    process_name or "unknown",
                    pid,
                    json.dumps(reasons),
                    json.dumps(features),
                    json.dumps(NORMAL_BASELINE),
                    json.dumps(affected_files[:80]),
                    int(files_backed_up),
                    1 if honeypot_files else 0,
                    json.dumps(honeypot_files),
                    json.dumps(containment_actions),
                    json.dumps(telemetry_snapshot[-60:]),
                    json.dumps(recommended),
                ),
            )
            conn.commit()
            row = conn.execute("SELECT * FROM incidents WHERE id = ?", (inc_id,)).fetchone()
            return self._row_to_dict(row)

    def mark_process_stopped(self, incident_id: Optional[str], message: str) -> None:
        if not incident_id:
            return
        now_iso = datetime.now(timezone.utc).isoformat()
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
            if not row:
                return
            actions = json.loads(row["containment_actions_json"] or "[]")
            if message not in actions:
                actions.append(message)
            conn.execute(
                "UPDATE incidents SET process_stopped_at = ?, containment_actions_json = ? WHERE id = ?",
                (now_iso, json.dumps(actions), incident_id),
            )
            conn.commit()

    def mark_restored(self, incident_id: Optional[str], files_restored: int, summary_msg: str) -> None:
        now_iso = datetime.now(timezone.utc).isoformat()
        with self._lock, self._connect() as conn:
            if not incident_id:
                row = conn.execute("SELECT * FROM incidents ORDER BY detected_at DESC LIMIT 1").fetchone()
            else:
                row = conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
            if not row:
                return
            actions = json.loads(row["containment_actions_json"] or "[]")
            actions.append(summary_msg)
            conn.execute(
                """
                UPDATE incidents
                SET status = 'restored', restored_at = ?, files_restored = ?, containment_actions_json = ?
                WHERE id = ?
                """,
                (now_iso, int(files_restored), json.dumps(actions), row["id"]),
            )
            conn.commit()

    def list_incidents(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM incidents ORDER BY detected_at DESC LIMIT ?",
                (max(1, int(limit)),),
            ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def get_incident(self, incident_id: str) -> Optional[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
        return self._row_to_dict(row) if row else None
