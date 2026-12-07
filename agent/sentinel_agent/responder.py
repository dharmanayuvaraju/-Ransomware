"""Local endpoint containment responder: read-only lock + clean file backup."""

from dataclasses import dataclass, field
from datetime import datetime, timezone
import logging
import os
from pathlib import Path
import shutil
import stat
from typing import Iterable, List, Optional, Set

from sentinel_agent.entropy import compute_file_entropy

logger = logging.getLogger(__name__)

LOCKED_EXTENSIONS: Set[str] = {".locked", ".encrypted", ".enc", ".crypt", ".ransom"}


@dataclass
class ResponseReport:
    """Summary of local containment actions taken on a confirmed detection."""

    folder_locked: bool
    backup_created: bool
    backup_dir: str
    files_backed_up: int
    files_locked: int
    actions_taken: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)


class LocalResponder:
    """Containment responder that isolates a watched directory and preserves clean files."""

    def __init__(self, entropy_cutoff: float = 6.8, max_backup_file_bytes: int = 25 * 1024 * 1024) -> None:
        self.entropy_cutoff = entropy_cutoff
        self.max_backup_file_bytes = max_backup_file_bytes

    def _is_untouched(self, path: Path, affected_set: Set[str]) -> bool:
        if path.name.startswith(".sentinel"):
            return False
        if path.suffix.lower() in LOCKED_EXTENSIONS:
            return False
        if any(tok in path.name.upper() for tok in ("HOW_TO_DECRYPT", "DECRYPT_INSTRUCTIONS", "RECOVER_FILES")):
            return False
        try:
            if path.stat().st_size > self.max_backup_file_bytes:
                return False
        except OSError:
            return False

        entropy = compute_file_entropy(path)
        if entropy is not None and entropy >= self.entropy_cutoff:
            return False
        # Even if in affected_set (e.g. opened/modified), low entropy non-.locked files are worth preserving
        return True

    def backup_untouched_files(
        self,
        watch_path: Path,
        backup_root: Path,
        affected_files: Optional[Iterable[str]] = None,
    ) -> tuple[Path, int, List[str]]:
        """Copy untouched files from ``watch_path`` into a timestamped backup directory."""
        timestamp_slug = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        dest_dir = backup_root / f"backup_{timestamp_slug}"
        dest_dir.mkdir(parents=True, exist_ok=True)

        affected_set = {str(Path(p).resolve()) for p in (affected_files or [])}
        copied = 0
        errors: List[str] = []

        if not watch_path.exists():
            return dest_dir, 0, [f"Watch path does not exist: {watch_path}"]

        for item in watch_path.rglob("*"):
            if not item.is_file():
                continue
            if not self._is_untouched(item, affected_set):
                continue
            try:
                rel = item.relative_to(watch_path)
                target = dest_dir / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(item, target)
                copied += 1
            except OSError as exc:
                errors.append(f"Backup failed for {item}: {exc}")

        return dest_dir, copied, errors

    def lock_folder_readonly(self, watch_path: Path) -> tuple[int, List[str]]:
        """Apply read-only permissions to files and directories under ``watch_path``."""
        locked_count = 0
        errors: List[str] = []
        if not watch_path.exists():
            return 0, [f"Watch path does not exist: {watch_path}"]

        dirs_to_lock: List[Path] = []
        for item in watch_path.rglob("*"):
            if item.name == ".sentinel_sandbox":
                continue
            if item.is_dir():
                dirs_to_lock.append(item)
                continue
            try:
                if os.name == "nt":
                    os.chmod(item, stat.S_IREAD)
                else:
                    os.chmod(item, stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)
                locked_count += 1
            except OSError as exc:
                errors.append(f"Lock failed for file {item}: {exc}")

        # Lock subdirectories bottom-up, then root watch_path (POSIX enforces dir mode; Windows sets R attribute)
        for directory in sorted(dirs_to_lock, key=lambda p: len(p.parts), reverse=True):
            try:
                if os.name == "nt":
                    os.chmod(directory, stat.S_IREAD)
                else:
                    os.chmod(directory, 0o555)
            except OSError as exc:
                errors.append(f"Lock failed for dir {directory}: {exc}")

        try:
            if os.name == "nt":
                os.chmod(watch_path, stat.S_IREAD)
            else:
                os.chmod(watch_path, 0o555)
        except OSError as exc:
            errors.append(f"Lock failed for root {watch_path}: {exc}")

        return locked_count, errors

    def unlock_folder(self, watch_path: Path) -> int:
        """Restore writable permissions on ``watch_path`` and all contained items."""
        unlocked = 0
        if not watch_path.exists():
            return 0

        try:
            if os.name == "nt":
                os.chmod(watch_path, stat.S_IWRITE | stat.S_IREAD)
            else:
                os.chmod(watch_path, 0o755)
        except OSError:
            pass

        # Unlock directories top-down first so POSIX permits child chmod
        all_items = sorted(watch_path.rglob("*"), key=lambda p: len(p.parts))
        for item in all_items:
            try:
                if item.is_dir():
                    os.chmod(item, (stat.S_IWRITE | stat.S_IREAD) if os.name == "nt" else 0o755)
                else:
                    os.chmod(item, (stat.S_IWRITE | stat.S_IREAD) if os.name == "nt" else 0o644)
                unlocked += 1
            except OSError:
                continue
        return unlocked

    def respond(
        self,
        watch_path: Path,
        backup_root: Path,
        affected_files: Optional[Iterable[str]] = None,
    ) -> ResponseReport:
        """Execute containment: back up untouched files first, then lock folder read-only."""
        actions: List[str] = []
        errors: List[str] = []

        backup_dir, backed_up, backup_errors = self.backup_untouched_files(
            watch_path, backup_root, affected_files
        )
        errors.extend(backup_errors)
        actions.append(f"Backed up {backed_up} untouched files to {backup_dir}")

        locked_count, lock_errors = self.lock_folder_readonly(watch_path)
        errors.extend(lock_errors)
        actions.append(f"Locked {locked_count} files and protected directory read-only")

        logger.warning(
            "Containment executed on %s: backed_up=%d locked=%d errors=%d",
            watch_path,
            backed_up,
            locked_count,
            len(errors),
        )
        return ResponseReport(
            folder_locked=len(lock_errors) == 0,
            backup_created=True,
            backup_dir=str(backup_dir),
            files_backed_up=backed_up,
            files_locked=locked_count,
            actions_taken=actions,
            errors=errors,
        )
