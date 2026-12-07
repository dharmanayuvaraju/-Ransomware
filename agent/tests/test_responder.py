"""Tests for local containment responder (backup + read-only lock)."""

import os
import pytest

from sentinel_agent.responder import LocalResponder


def test_responder_backs_up_untouched_and_locks(tmp_path):
    watch = tmp_path / "sandbox"
    backup = tmp_path / "backup"
    watch.mkdir()

    clean_file = watch / "report.txt"
    clean_file.write_text("Clean financial statement Q1 2026 " * 10, encoding="utf-8")

    locked_file = watch / "compromised.txt.locked"
    locked_file.write_bytes(os.urandom(1024))

    responder = LocalResponder()
    report = responder.respond(watch, backup, [str(locked_file)])

    try:
        assert report.backup_created is True
        assert report.files_backed_up == 1
        assert report.files_locked >= 2

        backed_up_files = list(tmp_path.glob("backup/**/report.txt"))
        assert len(backed_up_files) == 1
        assert backed_up_files[0].read_text(encoding="utf-8") == clean_file.read_text(encoding="utf-8")
        assert len(list(tmp_path.glob("backup/**/compromised.txt.locked"))) == 0

        # Clean file should now be read-only
        with pytest.raises(PermissionError):
            clean_file.write_text("overwrite attempt", encoding="utf-8")
    finally:
        responder.unlock_folder(watch)
