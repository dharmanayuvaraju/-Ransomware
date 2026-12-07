"""Sliding-window behavioural feature extraction for filesystem telemetry."""

from collections import Counter, deque
from dataclasses import dataclass, field
from pathlib import PurePath
import threading
import time
from typing import Deque, Dict, List, Optional


FEATURE_NAMES: List[str] = [
    "events_per_sec",
    "renames_per_sec",
    "avg_entropy",
    "new_file_rate",
    "extension_change_rate",
    "ransom_note_count",
]

RANSOM_NOTE_PATTERNS: tuple[str, ...] = (
    "HOW_TO_DECRYPT",
    "DECRYPT_INSTRUCTIONS",
    "RECOVER_FILES",
    "README",
)


def is_ransom_note_filename(path_str: str) -> bool:
    """Return True if the filename matches known ransom note naming conventions."""
    name_upper = PurePath(path_str).name.upper()
    stem_upper = PurePath(path_str).stem.upper()
    if any(token in name_upper for token in ("HOW_TO_DECRYPT", "DECRYPT_INSTRUCTIONS", "RECOVER_FILES")):
        return True
    if stem_upper == "README" or stem_upper.startswith("README_DECRYPT") or stem_upper.startswith("README_RECOVER"):
        return True
    return False


@dataclass(frozen=True)
class FileEventRecord:
    """Single normalized filesystem activity event with optional process attribution."""

    timestamp: float
    event_type: str  # "created" | "modified" | "moved" | "deleted"
    src_path: str
    dest_path: Optional[str] = None
    entropy: Optional[float] = None
    ext_changed: bool = False
    is_ransom_note: bool = False
    process_name: Optional[str] = None
    process_pid: Optional[int] = None


@dataclass
class WindowFeatures:
    """Aggregated behavioural telemetry over a sliding time window."""

    events_per_sec: float
    renames_per_sec: float
    avg_entropy: float
    new_file_rate: float
    extension_change_rate: float
    total_events: int
    window_seconds: float
    ransom_note_count: int = 0
    ransom_note_files: List[str] = field(default_factory=list)
    ransom_note_folders: List[str] = field(default_factory=list)
    process_name: Optional[str] = None
    process_pid: Optional[int] = None
    detected_processes: List[Dict[str, object]] = field(default_factory=list)
    affected_files: List[str] = field(default_factory=list)
    attack_started_at: Optional[float] = None

    def to_vector(self) -> List[float]:
        """Return features in the canonical order expected by the ML model."""
        return [
            self.events_per_sec,
            self.renames_per_sec,
            self.avg_entropy,
            self.new_file_rate,
            self.extension_change_rate,
            float(self.ransom_note_count),
        ]

    def to_dict(self) -> dict:
        """Serialize features for API telemetry payloads."""
        return {
            "events_per_sec": round(self.events_per_sec, 4),
            "renames_per_sec": round(self.renames_per_sec, 4),
            "avg_entropy": round(self.avg_entropy, 4),
            "new_file_rate": round(self.new_file_rate, 4),
            "extension_change_rate": round(self.extension_change_rate, 4),
            "ransom_note_count": self.ransom_note_count,
            "ransom_note_files": self.ransom_note_files,
            "ransom_note_folders": self.ransom_note_folders,
            "total_events": self.total_events,
            "window_seconds": self.window_seconds,
            "process_name": self.process_name,
            "process_pid": self.process_pid,
        }


def did_extension_change(src_path: str, dest_path: Optional[str]) -> bool:
    """Return True if a move/rename altered the file's final extension."""
    if not dest_path:
        return False
    src_ext = PurePath(src_path).suffix.lower()
    dst_ext = PurePath(dest_path).suffix.lower()
    return src_ext != dst_ext


class SlidingWindowExtractor:
    """Thread-safe sliding-window feature extractor over filesystem events."""

    def __init__(self, window_seconds: float = 5.0) -> None:
        if window_seconds <= 0:
            raise ValueError("window_seconds must be positive")
        self.window_seconds = float(window_seconds)
        self._events: Deque[FileEventRecord] = deque()
        self._lock = threading.Lock()

    def add_event(
        self,
        event_type: str,
        src_path: str,
        dest_path: Optional[str] = None,
        entropy: Optional[float] = None,
        timestamp: Optional[float] = None,
        process_name: Optional[str] = None,
        process_pid: Optional[int] = None,
    ) -> None:
        """Record a filesystem event and evict events outside the sliding window."""
        now = time.time() if timestamp is None else float(timestamp)
        ext_changed = did_extension_change(src_path, dest_path)
        target_path = dest_path or src_path
        note_hit = event_type in ("created", "modified", "moved") and is_ransom_note_filename(target_path)

        record = FileEventRecord(
            timestamp=now,
            event_type=event_type,
            src_path=src_path,
            dest_path=dest_path,
            entropy=entropy,
            ext_changed=ext_changed,
            is_ransom_note=note_hit,
            process_name=process_name,
            process_pid=process_pid,
        )
        with self._lock:
            self._events.append(record)
            self._prune_locked(now)

    def _prune_locked(self, now: float) -> None:
        cutoff = now - self.window_seconds
        while self._events and self._events[0].timestamp < cutoff:
            self._events.popleft()

    def clear(self) -> None:
        """Reset all buffered events (useful after containment or in tests)."""
        with self._lock:
            self._events.clear()

    def extract(self, now: Optional[float] = None) -> WindowFeatures:
        """Compute current behavioural features over the active sliding window."""
        current_ts = time.time() if now is None else float(now)
        with self._lock:
            self._prune_locked(current_ts)
            snapshot = list(self._events)

        total_events = len(snapshot)
        if total_events == 0:
            return WindowFeatures(
                events_per_sec=0.0,
                renames_per_sec=0.0,
                avg_entropy=0.0,
                new_file_rate=0.0,
                extension_change_rate=0.0,
                total_events=0,
                window_seconds=self.window_seconds,
            )

        renames = 0
        new_files = 0
        ext_changes = 0
        entropies: List[float] = []
        affected: List[str] = []
        seen_paths = set()
        ransom_notes: List[str] = []
        seen_notes = set()
        note_folders: List[str] = []
        seen_folders = set()
        proc_counts: Counter = Counter()
        earliest_suspicious: Optional[float] = None

        for ev in snapshot:
            if ev.event_type == "moved":
                renames += 1
            elif ev.event_type == "created":
                new_files += 1
            if ev.ext_changed:
                ext_changes += 1
            if ev.entropy is not None:
                entropies.append(ev.entropy)

            target = ev.dest_path or ev.src_path
            if ev.is_ransom_note and target not in seen_notes:
                seen_notes.add(target)
                ransom_notes.append(target)
                folder = str(PurePath(target).parent)
                if folder not in seen_folders:
                    seen_folders.add(folder)
                    note_folders.append(folder)

            if (ev.ext_changed or ev.is_ransom_note or (ev.entropy is not None and ev.entropy >= 6.8)) and earliest_suspicious is None:
                earliest_suspicious = ev.timestamp

            if ev.process_name and ev.process_pid is not None:
                proc_counts[(ev.process_name, ev.process_pid)] += 1

            if target not in seen_paths and len(affected) < 50:
                seen_paths.add(target)
                affected.append(target)

        w = self.window_seconds
        avg_ent = sum(entropies) / len(entropies) if entropies else 0.0
        attack_start = earliest_suspicious or snapshot[0].timestamp

        detected_procs = [
            {"name": name, "pid": pid, "event_count": cnt}
            for (name, pid), cnt in proc_counts.most_common(5)
        ]
        top_proc_name = detected_procs[0]["name"] if detected_procs else None
        top_proc_pid = detected_procs[0]["pid"] if detected_procs else None

        return WindowFeatures(
            events_per_sec=round(total_events / w, 4),
            renames_per_sec=round(renames / w, 4),
            avg_entropy=round(avg_ent, 4),
            new_file_rate=round(new_files / w, 4),
            extension_change_rate=round(ext_changes / w, 4),
            total_events=total_events,
            window_seconds=w,
            ransom_note_count=len(ransom_notes),
            ransom_note_files=ransom_notes,
            ransom_note_folders=note_folders,
            process_name=str(top_proc_name) if top_proc_name else None,
            process_pid=int(top_proc_pid) if top_proc_pid is not None else None,
            detected_processes=detected_procs,
            affected_files=affected,
            attack_started_at=attack_start,
        )
