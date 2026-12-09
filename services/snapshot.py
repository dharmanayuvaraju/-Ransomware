"""Rolling pre-attack snapshot manager for byte-exact containment & recovery."""

from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import shutil
import threading
from typing import Any, Dict, List, Optional, Tuple

from sentinel_agent.entropy import compute_file_entropy
from sentinel_agent.features import is_ransom_note_filename
from sentinel_agent.responder import LOCKED_EXTENSIONS
from sentinel_agent.simulator import SANDBOX_MARKER_FILE, XOR_MAGIC_HEADER


def sha256_file(path: Path) -> str:
    """Return hex SHA-256 digest of a file."""
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


class SnapshotManager:
    """Maintains a rolling pre-attack clean snapshot inside ``snapshot_dir``."""

    def __init__(
        self,
        sandbox_dir: Path,
        snapshot_dir: Path,
        *,
        exclude_dir_names: Optional[set] = None,
        entropy_cutoff: float = 6.8,
    ) -> None:
        self.sandbox_dir = Path(sandbox_dir)
        self.snapshot_dir = Path(snapshot_dir)
        self.files_dir = self.snapshot_dir / "files"
        self.manifest_path = self.snapshot_dir / "manifest.json"
        self.exclude_dir_names = exclude_dir_names or {".vault", ".sentinel"}
        self.entropy_cutoff = entropy_cutoff
        self._lock = threading.Lock()

    def _is_clean_protected_file(self, path: Path) -> bool:
        if not path.is_file():
            return False
        if path.name == SANDBOX_MARKER_FILE or path.name.startswith(".sentinel"):
            return False
        try:
            rel_parts = path.relative_to(self.sandbox_dir).parts
        except ValueError:
            return False
        if any(part in self.exclude_dir_names for part in rel_parts):
            return False
        if path.suffix.lower() in LOCKED_EXTENSIONS:
            return False
        if is_ransom_note_filename(path.name):
            return False
        try:
            with path.open("rb") as fh:
                head = fh.read(len(XOR_MAGIC_HEADER))
            if head == XOR_MAGIC_HEADER:
                return False
        except OSError:
            return False
        entropy = compute_file_entropy(path)
        if entropy is not None and entropy >= self.entropy_cutoff:
            return False
        return True

    def refresh_snapshot(self) -> Dict[str, Any]:
        """Hash and copy every clean protected file in sandbox into the rolling snapshot."""
        with self._lock:
            if not self.sandbox_dir.is_dir():
                return {"file_count": 0, "updated_at": None}

            self.snapshot_dir.mkdir(parents=True, exist_ok=True)
            staging_dir = self.snapshot_dir / "files_next"
            if staging_dir.exists():
                shutil.rmtree(staging_dir, ignore_errors=True)
            staging_dir.mkdir(parents=True, exist_ok=True)

            entries: Dict[str, Dict[str, Any]] = {}
            for item in sorted(self.sandbox_dir.rglob("*")):
                if not self._is_clean_protected_file(item):
                    continue
                try:
                    rel = item.relative_to(self.sandbox_dir).as_posix()
                    digest = sha256_file(item)
                    size = item.stat().st_size
                    dest = staging_dir / rel
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(item, dest)
                    entries[rel] = {"sha256": digest, "size": int(size)}
                except OSError:
                    continue

            if self.files_dir.exists():
                shutil.rmtree(self.files_dir, ignore_errors=True)
            staging_dir.rename(self.files_dir)

            updated_at = datetime.now(timezone.utc).isoformat()
            manifest = {
                "updated_at": updated_at,
                "file_count": len(entries),
                "files": entries,
            }
            self.manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
            return {"file_count": len(entries), "updated_at": updated_at}

    def get_manifest(self) -> Dict[str, Any]:
        with self._lock:
            if not self.manifest_path.is_file():
                return {"updated_at": None, "file_count": 0, "files": {}}
            try:
                return json.loads(self.manifest_path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                return {"updated_at": None, "file_count": 0, "files": {}}

    def snapshot_count(self) -> int:
        return int(self.get_manifest().get("file_count", 0))

    def restore_from_snapshot(self) -> Tuple[int, int]:
        """Ensure every snapshot file matches its recorded SHA-256 on disk; return (restored, verified)."""
        with self._lock:
            if not self.manifest_path.is_file():
                return 0, 0
            try:
                manifest = json.loads(self.manifest_path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                return 0, 0

            files_map: Dict[str, Dict[str, Any]] = manifest.get("files", {})
            restored = 0
            verified = 0
            for rel, meta in files_map.items():
                expected_hash = meta.get("sha256", "")
                snap_file = self.files_dir / rel
                target_file = self.sandbox_dir / rel
                if not snap_file.is_file():
                    continue
                needs_copy = not target_file.is_file()
                if not needs_copy:
                    try:
                        if sha256_file(target_file) != expected_hash:
                            needs_copy = True
                    except OSError:
                        needs_copy = True
                if needs_copy:
                    target_file.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(snap_file, target_file)
                    restored += 1
                verified += 1
            return restored, verified

    def verify_checksums(self) -> Tuple[int, int]:
        """Compare live sandbox files against snapshot manifest SHA-256 checksums."""
        manifest = self.get_manifest()
        files_map: Dict[str, Dict[str, Any]] = manifest.get("files", {})
        if not files_map:
            return 0, 0
        matched = 0
        for rel, meta in files_map.items():
            target = self.sandbox_dir / rel
            if not target.is_file():
                continue
            try:
                if sha256_file(target) == meta.get("sha256"):
                    matched += 1
            except OSError:
                continue
        return matched, len(files_map)

    def clear_snapshot(self) -> None:
        with self._lock:
            if self.snapshot_dir.exists():
                shutil.rmtree(self.snapshot_dir, ignore_errors=True)
