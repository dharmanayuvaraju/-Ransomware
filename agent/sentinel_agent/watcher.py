"""Filesystem watcher bridging watchdog events, psutil attribution, and command polling."""

import logging
from pathlib import Path
import threading
import time
from typing import Callable, Optional

from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

from sentinel_agent.config import AgentSettings
from sentinel_agent.detector import DetectionResult, TwoLayerDetector
from sentinel_agent.entropy import compute_file_entropy
from sentinel_agent.features import SlidingWindowExtractor
from sentinel_agent.process_tracker import ProcessTracker
from sentinel_agent.responder import LocalResponder, ResponseReport
from sentinel_agent.simulator import is_restore_suppressed

logger = logging.getLogger(__name__)


class _SentinelEventHandler(FileSystemEventHandler):
    """Forwards watchdog filesystem events with process attribution into SlidingWindowExtractor."""

    def __init__(
        self,
        extractor: SlidingWindowExtractor,
        tracker: ProcessTracker,
        watch_root: Path,
    ) -> None:
        super().__init__()
        self.extractor = extractor
        self.tracker = tracker
        self.watch_root = watch_root

    def _should_ignore(self, path_str: str) -> bool:
        name = Path(path_str).name
        if name.startswith(".sentinel"):
            return True
        if is_restore_suppressed(self.watch_root):
            return True
        return False

    def _attr_proc(self, path_str: str) -> tuple[Optional[str], Optional[int]]:
        info = self.tracker.identify_process(Path(path_str), self.watch_root)
        return (info.name, info.pid) if info else (None, None)

    def on_created(self, event: FileSystemEvent) -> None:
        if event.is_directory or self._should_ignore(event.src_path):
            return
        entropy = compute_file_entropy(Path(event.src_path))
        proc_name, proc_pid = self._attr_proc(event.src_path)
        self.extractor.add_event(
            "created",
            event.src_path,
            entropy=entropy,
            process_name=proc_name,
            process_pid=proc_pid,
        )

    def on_modified(self, event: FileSystemEvent) -> None:
        if event.is_directory or self._should_ignore(event.src_path):
            return
        entropy = compute_file_entropy(Path(event.src_path))
        proc_name, proc_pid = self._attr_proc(event.src_path)
        self.extractor.add_event(
            "modified",
            event.src_path,
            entropy=entropy,
            process_name=proc_name,
            process_pid=proc_pid,
        )

    def on_moved(self, event: FileSystemEvent) -> None:
        if event.is_directory:
            return
        dest = getattr(event, "dest_path", None)
        if self._should_ignore(event.src_path) and (not dest or self._should_ignore(dest)):
            return
        target = dest or event.src_path
        entropy = compute_file_entropy(Path(target)) if dest else None
        proc_name, proc_pid = self._attr_proc(target)
        self.extractor.add_event(
            "moved",
            event.src_path,
            dest_path=dest,
            entropy=entropy,
            process_name=proc_name,
            process_pid=proc_pid,
        )

    def on_deleted(self, event: FileSystemEvent) -> None:
        if event.is_directory or self._should_ignore(event.src_path):
            return
        proc_name, proc_pid = self._attr_proc(event.src_path)
        self.extractor.add_event(
            "deleted",
            event.src_path,
            process_name=proc_name,
            process_pid=proc_pid,
        )


class EndpointMonitor:
    """Runs the filesystem observer, periodic scoring loop, and containment trigger."""

    def __init__(
        self,
        settings: AgentSettings,
        detector: TwoLayerDetector,
        on_detection: Optional[Callable[[DetectionResult, Optional[ResponseReport]], None]] = None,
        on_telemetry: Optional[Callable[[DetectionResult], None]] = None,
        on_heartbeat: Optional[Callable[[], None]] = None,
        on_poll_commands: Optional[Callable[[], None]] = None,
    ) -> None:
        self.settings = settings
        self.detector = detector
        self.on_detection = on_detection
        self.on_telemetry = on_telemetry
        self.on_heartbeat = on_heartbeat
        self.on_poll_commands = on_poll_commands

        self.extractor = SlidingWindowExtractor(window_seconds=settings.window_seconds)
        self.tracker = ProcessTracker()
        self.responder = LocalResponder(entropy_cutoff=settings.rule_entropy_threshold)
        self._observer: Optional[Observer] = None
        self._stop_event = threading.Event()
        self._last_alert_ts: float = 0.0
        self._last_heartbeat_ts: float = 0.0
        self._suppress_until: float = 0.0

    def suppress_for(self, seconds: float = 5.0) -> None:
        """Pause detection and clear buffered window events during restore operations."""
        self._suppress_until = max(self._suppress_until, time.time() + max(0.5, seconds))
        self.extractor.clear()

    def start(self) -> None:
        """Start watching ``settings.watch_path`` and run the evaluation loop."""
        self.settings.watch_path.mkdir(parents=True, exist_ok=True)
        handler = _SentinelEventHandler(self.extractor, self.tracker, self.settings.watch_path)
        self._observer = Observer()
        self._observer.schedule(handler, str(self.settings.watch_path), recursive=True)
        self._observer.start()
        logger.info("Watching protected directory: %s", self.settings.watch_path.resolve())

    def stop(self) -> None:
        """Stop the observer and background scoring loop."""
        self._stop_event.set()
        if self._observer is not None:
            self._observer.stop()
            self._observer.join(timeout=5.0)
            self._observer = None

    def step(self) -> Optional[DetectionResult]:
        """Run one evaluation, command-poll, & heartbeat cycle."""
        now = time.time()

        if self.on_poll_commands:
            self.on_poll_commands()

        if self.on_heartbeat and (now - self._last_heartbeat_ts >= self.settings.heartbeat_seconds):
            self._last_heartbeat_ts = now
            self.on_heartbeat()

        if now < self._suppress_until or is_restore_suppressed(self.settings.watch_path):
            self.extractor.clear()
            return None

        features = self.extractor.extract(now=now)
        result = self.detector.score(features)

        if result.is_ransomware:
            if now - self._last_alert_ts >= self.settings.alert_cooldown_seconds:
                self._last_alert_ts = now
                report: Optional[ResponseReport] = None
                if self.settings.response_enabled:
                    report = self.responder.respond(
                        self.settings.watch_path,
                        self.settings.backup_path,
                        features.affected_files,
                    )
                if self.on_detection:
                    self.on_detection(result, report)
                self.extractor.clear()
        elif features.total_events > 0 and self.on_telemetry:
            self.on_telemetry(result)

        return result

    def run_forever(self) -> None:
        """Blocking loop scoring sliding windows until interrupted."""
        self.start()
        try:
            while not self._stop_event.is_set():
                self.step()
                self._stop_event.wait(self.settings.telemetry_interval_seconds)
        finally:
            self.stop()
