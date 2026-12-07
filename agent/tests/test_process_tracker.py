"""Tests for psutil process attribution and safe one-click process termination."""

import subprocess
import sys
import time

import psutil

from sentinel_agent.process_tracker import ProcessTracker, stop_process_by_pid


def test_process_tracker_identifies_and_stops_subprocess(tmp_path):
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir()
    target_file = sandbox / "held_file.txt"

    # Spawn a harmless child python process holding an open write handle in sandbox
    script = (
        f"import time; f = open({str(target_file)!r}, 'w'); "
        f"f.write('active write'); f.flush(); time.sleep(15)"
    )
    proc = subprocess.Popen([sys.executable, "-c", script])
    try:
        tracker = ProcessTracker()
        found = None
        for _ in range(15):
            found = tracker.identify_process(target_file, sandbox)
            if found and found.pid == proc.pid:
                break
            time.sleep(0.15)

        assert found is not None
        assert found.pid == proc.pid
        assert "python" in found.name.lower()

        ok, msg = stop_process_by_pid(proc.pid, expected_name=found.name)
        assert ok is True
        assert str(proc.pid) in msg
        proc.wait(timeout=3)
        assert not psutil.pid_exists(proc.pid)
    finally:
        if proc.poll() is None:
            proc.kill()
