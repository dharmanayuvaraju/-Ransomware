"""Tests for safe simulator sandbox boundaries, ransom note drops, and reversible XOR restoration."""

import hashlib
from pathlib import Path
import pytest

from sentinel_agent.entropy import compute_file_entropy
from sentinel_agent.simulator import (
    SandboxSafetyError,
    assert_safe_sandbox_path,
    init_sandbox,
    restore_sandbox,
    run_attack_simulation,
)


def test_sandbox_guard_blocks_unsafe_paths(tmp_path):
    allowed = tmp_path / "sandbox"
    init_sandbox(allowed, allowed, num_files=4)

    outside = tmp_path / "other_folder"
    outside.mkdir()
    with pytest.raises(SandboxSafetyError):
        assert_safe_sandbox_path(outside, allowed)

    # Path traversal escaping sandbox
    with pytest.raises(SandboxSafetyError):
        assert_safe_sandbox_path(allowed / ".." / "other_folder", allowed)

    with pytest.raises(SandboxSafetyError):
        assert_safe_sandbox_path(Path.home(), allowed)

    unmarked = tmp_path / "unmarked_sandbox"
    unmarked.mkdir()
    with pytest.raises(SandboxSafetyError):
        assert_safe_sandbox_path(unmarked, unmarked, require_marker=True)


def test_simulator_mixed_extensions_ransom_notes_and_perfect_restore(tmp_path):
    sandbox = tmp_path / "sandbox"
    init_sandbox(sandbox, sandbox, num_files=8)

    originals = {
        str(p.relative_to(sandbox)): p.read_bytes()
        for p in sandbox.rglob("*")
        if p.is_file() and p.name != ".sentinel_sandbox"
    }
    assert len(originals) == 8

    summary = run_attack_simulation(sandbox, sandbox, delay_ms=0, extension_mode="mixed")
    assert summary.files_processed == 8
    assert summary.ransom_notes_dropped >= 1
    assert (sandbox / "HOW_TO_DECRYPT.txt").is_file()

    locked_files = list(sandbox.rglob("*.locked"))
    encrypted_files = list(sandbox.rglob("*.encrypted"))
    assert len(locked_files) >= 1
    assert len(encrypted_files) >= 1
    assert len(locked_files) + len(encrypted_files) == 8

    for lf in locked_files + encrypted_files:
        ent = compute_file_entropy(lf)
        assert ent is not None and ent > 7.2

    restore_summary = restore_sandbox(sandbox, sandbox)
    assert restore_summary.restored is True
    assert restore_summary.files_processed == 8
    assert restore_summary.ransom_notes_dropped >= 1
    assert list(sandbox.rglob("*.locked")) == []
    assert list(sandbox.rglob("*.encrypted")) == []
    assert not (sandbox / "HOW_TO_DECRYPT.txt").exists()

    for rel_path, expected_bytes in originals.items():
        restored_path = sandbox / rel_path
        assert restored_path.exists()
        actual_bytes = restored_path.read_bytes()
        assert actual_bytes == expected_bytes
        assert hashlib.sha256(actual_bytes).hexdigest() == hashlib.sha256(expected_bytes).hexdigest()


def test_simulator_refuses_symlinks_escaping_sandbox(tmp_path, monkeypatch):
    sandbox = tmp_path / "sandbox"
    init_sandbox(sandbox, sandbox, num_files=3)
    outside = tmp_path / "outside_target"
    outside.mkdir()
    (outside / "secret.txt").write_text("do not touch", encoding="utf-8")

    escape_link = sandbox / "escape_link"
    try:
        escape_link.symlink_to(outside, target_is_directory=True)
    except OSError:
        # Windows without Developer Mode / SeCreateSymbolicLinkPrivilege: simulate symlink resolution
        real_resolve = Path.resolve

        def fake_resolve(self, *args, **kwargs):
            if self == escape_link:
                return outside.resolve()
            return real_resolve(self, *args, **kwargs)

        monkeypatch.setattr(Path, "resolve", fake_resolve)

    with pytest.raises(SandboxSafetyError):
        assert_safe_sandbox_path(escape_link, sandbox, require_marker=False)

    with pytest.raises(SandboxSafetyError):
        run_attack_simulation(escape_link, sandbox, delay_ms=0)

