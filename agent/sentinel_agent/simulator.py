"""Safe ransomware simulator for testing and live product demos.

Strictly refuses to operate outside a designated, marked sandbox directory.
Demonstrates fast file changes, high-entropy reversible XOR writes, mass
renames to `.locked` / `.encrypted`, and a fake ransom note drop, while
`restore_sandbox` reverses every change byte-for-byte.
"""

from dataclasses import dataclass
import hashlib
import logging
import os
from pathlib import Path
import tempfile
import time
from typing import List, Optional

from sentinel_agent.responder import LOCKED_EXTENSIONS, LocalResponder

logger = logging.getLogger(__name__)

SANDBOX_MARKER_FILE = ".sentinel_sandbox"
XOR_MAGIC_HEADER = b"SENTINEL_SIM_XOR_V1:"
RANSOM_NOTE_HEADER = "SENTINEL_SIM_RANSOM_NOTE_V1\n"
XOR_SEED = b"sentinel-safe-reversible-demo-key-2026"

FORBIDDEN_ROOTS = {
    "/",
    "c:\\",
    "d:\\",
    "windows",
    "program files",
    "program files (x86)",
    "system32",
    "etc",
    "usr",
    "bin",
    "sbin",
    "var",
    "system",
    "library",
}


class SandboxSafetyError(RuntimeError):
    """Raised whenever a simulator action targets a path outside the verified sandbox."""


@dataclass
class SimulationSummary:
    """Metrics returned by a safe simulation or restore run."""

    sandbox_dir: str
    files_processed: int
    ransom_notes_dropped: int
    duration_seconds: float
    restored: bool = False


def _xor_keystream_transform(data: bytes) -> bytes:
    """Self-inverse XOR transform using a deterministic SHA-256 counter keystream."""
    out = bytearray(len(data))
    block_idx = 0
    offset = 0
    while offset < len(data):
        digest = hashlib.sha256(XOR_SEED + block_idx.to_bytes(4, "big")).digest()
        chunk_len = min(len(digest), len(data) - offset)
        for i in range(chunk_len):
            out[offset + i] = data[offset + i] ^ digest[i]
        offset += chunk_len
        block_idx += 1
    return bytes(out)


def assert_safe_sandbox_path(
    target_dir: Path,
    allowed_sandbox_root: Path,
    *,
    require_marker: bool = True,
) -> Path:
    """Enforce hard-coded sandbox path boundaries before any file mutation."""
    resolved_target = target_dir.resolve()
    resolved_root = allowed_sandbox_root.resolve()
    home_dir = Path.home().resolve()

    if len(resolved_target.parts) <= 1:
        raise SandboxSafetyError(f"Refusing filesystem root path: {resolved_target}")

    if resolved_target == home_dir:
        raise SandboxSafetyError(f"Refusing user home directory: {resolved_target}")

    for part in resolved_target.parts:
        if part.lower().rstrip("\\/") in FORBIDDEN_ROOTS and "sandbox" not in resolved_target.name.lower():
            raise SandboxSafetyError(f"Refusing protected system path segment '{part}' in {resolved_target}")

    if not resolved_target.is_relative_to(resolved_root):
        raise SandboxSafetyError(
            f"Target path {resolved_target} is outside configured sandbox root {resolved_root}"
        )

    if "sandbox" not in resolved_root.name.lower() and not (resolved_root / SANDBOX_MARKER_FILE).exists():
        raise SandboxSafetyError(
            f"Sandbox root {resolved_root} must be explicitly named '*sandbox*' or contain {SANDBOX_MARKER_FILE}"
        )

    if require_marker and not (resolved_root / SANDBOX_MARKER_FILE).is_file():
        raise SandboxSafetyError(
            f"Missing sandbox marker {resolved_root / SANDBOX_MARKER_FILE}. Run init-sandbox first."
        )

    return resolved_target


def init_sandbox(sandbox_dir: Path, allowed_sandbox_root: Path, num_files: int = 24) -> int:
    """Create the sandbox directory, marker file, subfolder, and realistic sample documents."""
    safe_dir = assert_safe_sandbox_path(sandbox_dir, allowed_sandbox_root, require_marker=False)
    safe_dir.mkdir(parents=True, exist_ok=True)
    LocalResponder().unlock_folder(safe_dir)

    marker = safe_dir / SANDBOX_MARKER_FILE
    marker.write_text("Sentinel Safe Simulator Sandbox — Authorized Test Folder Only\n", encoding="utf-8")

    sub_dir = safe_dir / "finance_archive"
    sub_dir.mkdir(exist_ok=True)

    templates = [
        ("quarterly_financials_{i}.csv", "quarter,revenue,expenses,margin\n2026-Q1,1245000,780000,0.37\n2026-Q2,1390000,810000,0.41\n"),
        ("customer_records_{i}.json", '{{"org": "Acme Corp", "record_id": {i}, "status": "active", "tier": "enterprise"}}\n'),
        ("incident_playbook_{i}.md", "# Incident Playbook {i}\n\n1. Isolate host.\n2. Snapshot volatile memory.\n3. Rotate credentials.\n"),
        ("engineering_notes_{i}.txt", "Deployment checklist item {i}: verify TLS certificates, database backups, and RBAC policies.\n" * 12),
    ]

    created = 0
    for idx in range(num_files):
        fname_tpl, body_tpl = templates[idx % len(templates)]
        parent = sub_dir if idx >= num_files - 4 else safe_dir
        file_path = parent / fname_tpl.format(i=idx + 1)
        if not file_path.exists():
            file_path.write_text(body_tpl.format(i=idx + 1) * 4, encoding="utf-8")
            created += 1

    return created


def simulate_normal_activity(
    sandbox_dir: Path,
    allowed_sandbox_root: Path,
    cycles: int = 6,
    delay_seconds: float = 0.8,
) -> SimulationSummary:
    """Simulate benign office/developer file reads and slow edits in the sandbox."""
    safe_dir = assert_safe_sandbox_path(sandbox_dir, allowed_sandbox_root, require_marker=True)
    start = time.perf_counter()
    processed = 0

    candidates = [
        p for p in sorted(safe_dir.rglob("*"))
        if p.is_file()
        and p.name != SANDBOX_MARKER_FILE
        and p.suffix.lower() not in LOCKED_EXTENSIONS
    ]
    if not candidates:
        init_sandbox(safe_dir, allowed_sandbox_root, num_files=12)
        candidates = [
            p for p in sorted(safe_dir.rglob("*"))
            if p.is_file() and p.name != SANDBOX_MARKER_FILE
        ]

    for i in range(cycles):
        target = candidates[i % len(candidates)]
        try:
            existing = target.read_text(encoding="utf-8", errors="ignore")
            target.write_text(existing + f"\n# Benign edit {i + 1} at {time.time():.2f}\n", encoding="utf-8")
            processed += 1
        except OSError:
            break
        time.sleep(delay_seconds)

    return SimulationSummary(
        sandbox_dir=str(safe_dir),
        files_processed=processed,
        ransom_notes_dropped=0,
        duration_seconds=round(time.perf_counter() - start, 3),
        restored=False,
    )


def _drop_fake_ransom_note(folder: Path, filename: str) -> bool:
    note_path = folder / filename
    try:
        note_path.write_text(
            f"{RANSOM_NOTE_HEADER}"
            "=== SENTINEL SAFE RANSOMWARE SIMULATION ===\n"
            "This harmless marker file simulates a ransomware ransom note drop\n"
            "(HOW_TO_DECRYPT / RECOVER_FILES) inside the authorized sandbox.\n"
            "Run `python -m sentinel_agent.cli restore` to remove this note and\n"
            "restore all simulated files byte-for-byte.\n",
            encoding="utf-8",
        )
        return True
    except OSError:
        return False


def run_attack_simulation(
    sandbox_dir: Path,
    allowed_sandbox_root: Path,
    delay_ms: int = 35,
    max_files: Optional[int] = None,
    extension_mode: str = "mixed",
    hold_seconds: float = 0.0,
) -> SimulationSummary:
    """Run reversible fake-ransomware behaviour strictly inside the sandbox folder.

    Rewrites target files with high-entropy reversible XOR bytes, renames files to
    `.locked` / `.encrypted`, and drops fake ransom note files.
    """
    safe_dir = assert_safe_sandbox_path(sandbox_dir, allowed_sandbox_root, require_marker=True)
    start = time.perf_counter()
    processed = 0
    notes_dropped = 0

    targets: List[Path] = [
        p for p in sorted(safe_dir.rglob("*"))
        if p.is_file()
        and p.name != SANDBOX_MARKER_FILE
        and p.suffix.lower() not in LOCKED_EXTENSIONS
        and not p.name.startswith("HOW_TO_DECRYPT")
        and not p.name.startswith("RECOVER_FILES")
    ]
    if max_files is not None:
        targets = targets[:max_files]

    if _drop_fake_ransom_note(safe_dir, "HOW_TO_DECRYPT.txt"):
        notes_dropped += 1
    sub_dir = safe_dir / "finance_archive"
    if sub_dir.is_dir() and _drop_fake_ransom_note(sub_dir, "RECOVER_FILES.txt"):
        notes_dropped += 1

    for idx, target in enumerate(targets):
        try:
            plaintext = target.read_bytes()
            if plaintext.startswith(XOR_MAGIC_HEADER):
                continue
            encoded = XOR_MAGIC_HEADER + _xor_keystream_transform(plaintext)
            target.write_bytes(encoded)
            if extension_mode == "encrypted":
                ext = ".encrypted"
            elif extension_mode == "locked":
                ext = ".locked"
            else:
                ext = ".locked" if idx % 2 == 0 else ".encrypted"
            locked_path = target.with_name(target.name + ext)
            os.replace(target, locked_path)
            processed += 1
            if delay_ms > 0:
                time.sleep(delay_ms / 1000.0)
        except PermissionError:
            logger.info("Simulation halted by endpoint containment lock at %s", target)
            break
        except OSError as exc:
            logger.debug("Skipping %s during simulation: %s", target, exc)
            continue

    # Optional dwell time so live one-click process stop demos can terminate the running simulator PID
    if hold_seconds > 0:
        time.sleep(hold_seconds)

    return SimulationSummary(
        sandbox_dir=str(safe_dir),
        files_processed=processed,
        ransom_notes_dropped=notes_dropped,
        duration_seconds=round(time.perf_counter() - start, 3),
        restored=False,
    )


def _restore_suppress_file(sandbox_dir: Path) -> Path:
    digest = hashlib.sha256(str(sandbox_dir.resolve()).encode("utf-8")).hexdigest()[:16]
    return Path(tempfile.gettempdir()) / f"sentinel_restore_suppress_{digest}.txt"


def mark_restore_suppression(sandbox_dir: Path, seconds: float = 5.0) -> None:
    """Record a short suppression window so restore file writes never trigger alerts."""
    try:
        until_ts = time.time() + max(0.5, float(seconds))
        _restore_suppress_file(sandbox_dir).write_text(f"{until_ts:.6f}", encoding="utf-8")
    except OSError:
        pass


def is_restore_suppressed(watch_dir: Path) -> bool:
    """Return True if ``watch_dir`` is currently inside a post-restore suppression window."""
    marker = _restore_suppress_file(watch_dir)
    if not marker.is_file():
        return False
    try:
        until_ts = float(marker.read_text(encoding="utf-8").strip())
        return time.time() < until_ts
    except (OSError, ValueError):
        return False


def restore_sandbox(
    sandbox_dir: Path,
    allowed_sandbox_root: Path,
    suppress_seconds: float = 5.0,
) -> SimulationSummary:
    """Unlock containment, remove simulated ransom notes, and restore all XOR files."""
    safe_dir = assert_safe_sandbox_path(sandbox_dir, allowed_sandbox_root, require_marker=True)
    start = time.perf_counter()

    mark_restore_suppression(safe_dir, seconds=suppress_seconds)
    LocalResponder().unlock_folder(safe_dir)

    restored_count = 0
    notes_removed = 0
    for item in sorted(safe_dir.rglob("*")):
        if not item.is_file():
            continue

        # Remove simulated ransom notes tagged with our simulation header
        if item.name.upper().startswith(("HOW_TO_DECRYPT", "RECOVER_FILES", "DECRYPT_INSTRUCTIONS")):
            try:
                head = item.read_text(encoding="utf-8", errors="ignore")[:64]
                if head.startswith(RANSOM_NOTE_HEADER.strip()):
                    item.unlink()
                    notes_removed += 1
                    continue
            except OSError:
                pass

        matched_ext = next((ext for ext in (".locked", ".encrypted") if item.name.endswith(ext)), None)
        raw = item.read_bytes()
        if raw.startswith(XOR_MAGIC_HEADER):
            payload = raw[len(XOR_MAGIC_HEADER):]
            plaintext = _xor_keystream_transform(payload)
            item.write_bytes(plaintext)
            if not matched_ext:
                restored_count += 1

        if not matched_ext:
            continue

        original_name = item.name[: -len(matched_ext)]
        original_path = item.with_name(original_name)
        os.replace(item, original_path)
        restored_count += 1

    mark_restore_suppression(safe_dir, seconds=suppress_seconds)
    return SimulationSummary(
        sandbox_dir=str(safe_dir),
        files_processed=restored_count,
        ransom_notes_dropped=notes_removed,
        duration_seconds=round(time.perf_counter() - start, 3),
        restored=True,
    )
