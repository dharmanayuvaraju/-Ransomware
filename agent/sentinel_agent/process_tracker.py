"""Cross-platform process attribution and safe termination via psutil."""

from dataclasses import dataclass
import logging
import os
from pathlib import Path
import time
from typing import Dict, Optional, Set, Tuple

import psutil

logger = logging.getLogger(__name__)

PROTECTED_PROCESS_NAMES: Set[str] = {
    "system",
    "system idle process",
    "init",
    "systemd",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "smss.exe",
    "winlogon.exe",
    "kernel_task",
    "launchd",
}


@dataclass(frozen=True)
class ProcessInfo:
    """Identifies an OS process responsible for filesystem activity."""

    pid: int
    name: str
    cmdline: str = ""


class ProcessTracker:
    """Attributes file events to active OS processes and supports safe PID termination."""

    def __init__(self) -> None:
        self._own_pid = os.getpid()
        self._prev_write_bytes: Dict[int, int] = {}
        self._last_match: Optional[Tuple[float, ProcessInfo]] = None

    def _safe_proc_info(self, proc: psutil.Process) -> Optional[ProcessInfo]:
        try:
            pid = proc.pid
            if pid <= 1 or pid == self._own_pid:
                return None
            name = proc.name() or f"pid-{pid}"
            if name.lower() in PROTECTED_PROCESS_NAMES:
                return None
            cmd_parts = proc.cmdline() or []
            cmdline = " ".join(cmd_parts[:8])
            return ProcessInfo(pid=pid, name=name, cmdline=cmdline)
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            return None

    def identify_process(
        self,
        target_path: Path,
        watch_root: Path,
        exclude_pids: Optional[Set[int]] = None,
    ) -> Optional[ProcessInfo]:
        """Identify the process writing/renaming ``target_path`` inside ``watch_root``."""
        excluded = set(exclude_pids or set())
        excluded.add(self._own_pid)

        try:
            resolved_target = str(target_path.resolve()).lower()
        except OSError:
            resolved_target = str(target_path).lower()
        try:
            resolved_root = str(watch_root.resolve()).lower()
        except OSError:
            resolved_root = str(watch_root).lower()
        root_name = watch_root.name.lower()

        best_io_candidate: Optional[Tuple[int, ProcessInfo]] = None
        cmdline_candidate: Optional[ProcessInfo] = None

        for proc in psutil.process_iter(["pid", "name"]):
            if proc.pid in excluded or proc.pid <= 4:
                continue
            info = self._safe_proc_info(proc)
            if not info:
                continue

            # 1. Exact open_files() match
            try:
                for opened in proc.open_files():
                    op_lower = opened.path.lower()
                    if op_lower == resolved_target or resolved_root in op_lower:
                        self._last_match = (time.monotonic(), info)
                        return info
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
                pass

            # 2. Check command line targeting simulator / watched directory
            cmd_lower = info.cmdline.lower()
            if "sentinel_agent" in cmd_lower and "simulate" in cmd_lower:
                cmdline_candidate = info
            elif root_name and root_name in cmd_lower and "sentinel_agent.cli run" not in cmd_lower:
                if cmdline_candidate is None:
                    cmdline_candidate = info

            # 3. Measure write_bytes delta via io_counters()
            try:
                io = proc.io_counters()
                prev = self._prev_write_bytes.get(proc.pid)
                self._prev_write_bytes[proc.pid] = io.write_bytes
                if prev is not None:
                    delta = io.write_bytes - prev
                    if delta > 0 and (best_io_candidate is None or delta > best_io_candidate[0]):
                        best_io_candidate = (delta, info)
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, AttributeError, OSError):
                pass

        if cmdline_candidate is not None:
            self._last_match = (time.monotonic(), cmdline_candidate)
            return cmdline_candidate

        if best_io_candidate is not None:
            self._last_match = (time.monotonic(), best_io_candidate[1])
            return best_io_candidate[1]

        # 4. Short-lived burst cache (valid for 2.5s while process still exists)
        if self._last_match is not None:
            ts, cached = self._last_match
            if (time.monotonic() - ts) <= 2.5 and psutil.pid_exists(cached.pid):
                return cached

        return None


def stop_process_by_pid(
    pid: int,
    expected_name: Optional[str] = None,
    timeout_seconds: float = 3.0,
) -> Tuple[bool, str]:
    """Terminate a suspicious process by PID with safety guards and confirmation."""
    if pid <= 4 or pid == os.getpid():
        return False, f"Refused to terminate protected/self PID {pid}"

    try:
        proc = psutil.Process(pid)
    except psutil.NoSuchProcess:
        return True, f"Process PID {pid} is no longer running (already terminated)"

    try:
        actual_name = proc.name()
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        actual_name = expected_name or f"pid-{pid}"

    if actual_name.lower() in PROTECTED_PROCESS_NAMES:
        return False, f"Refused to terminate critical system process '{actual_name}' (PID {pid})"

    try:
        proc.terminate()
        gone, alive = psutil.wait_procs([proc], timeout=timeout_seconds)
        if alive:
            for p in alive:
                p.kill()
            _, still_alive = psutil.wait_procs(alive, timeout=1.5)
            if still_alive:
                return False, f"Process {actual_name} (PID {pid}) resisted SIGKILL"

        if not psutil.pid_exists(pid):
            return True, f"Confirmed process {actual_name} (PID {pid}) terminated"

        try:
            if psutil.Process(pid).status() == psutil.STATUS_ZOMBIE:
                return True, f"Confirmed process {actual_name} (PID {pid}) terminated (zombie reaped)"
        except psutil.NoSuchProcess:
            return True, f"Confirmed process {actual_name} (PID {pid}) terminated"

        return True, f"Confirmed process {actual_name} (PID {pid}) stopped"
    except psutil.NoSuchProcess:
        return True, f"Confirmed process {actual_name} (PID {pid}) exited"
    except psutil.AccessDenied as exc:
        return False, f"Permission denied stopping {actual_name} (PID {pid}): {exc}"
    except Exception as exc:  # pragma: no cover
        return False, f"Error stopping {actual_name} (PID {pid}): {exc}"
