"""Honeypot canary decoy files inside ./sandbox/.vault for instant tripwire detection."""

from datetime import datetime, timezone
import hashlib
import io
from pathlib import Path
import threading
from typing import Any, Dict, List, Optional
import zipfile

HONEYPOT_FOLDER_NAME = ".vault"


def _build_zip_bytes() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("albums/2025_trip_index.txt", "Family archive index (canary decoy).\n")
        zf.writestr("albums/checksums.txt", "IMG_001.jpg sha256:0000000000000000\n")
    return buf.getvalue()


def _honeypot_payloads() -> Dict[str, bytes]:
    return {
        "passwords_backup.xlsx": (
            b"Service,Username,PasswordHint,VaultNote\n"
            b"CorpSSO,admin_vault,Canary-Trap-01,Internal Credential Decoy\n"
            b"CloudRoot,secops_root,Canary-Trap-02,Audit Decoy Entry\n"
        ),
        "wallet_recovery_seed.txt": (
            b"# Sentinel Decoy Canary\n"
            b"mnemonic_backup: decoy-word-1 decoy-word-2 decoy-word-3 decoy-word-4\n"
            b"note: Any write, rename, or encryption touching this file signals ransomware.\n"
        ),
        "payroll_2026_final.xlsx": (
            b"EmployeeID,Department,Band,Cycle\n"
            b"EMP-1001,Finance,L5,2026-Q4\n"
            b"EMP-1002,Security,L6,2026-Q4\n"
        ),
        "board_minutes_confidential.docx": (
            b"CONFIDENTIAL BOARD MINUTES - CANARY DECOY\n"
            b"Agenda Item 1: Treasury Reserve Policy & Access Control Audit\n"
            b"Distribution: Executive Committee Only\n"
        ),
        "family_photos_backup.zip": _build_zip_bytes(),
    }


class HoneypotManager:
    """Creates, verifies, and monitors decoy files that trigger immediate High alerts if touched."""

    def __init__(self, sandbox_dir: Path) -> None:
        self.sandbox_dir = Path(sandbox_dir)
        self.vault_dir = self.sandbox_dir / HONEYPOT_FOLDER_NAME
        self._payloads = _honeypot_payloads()
        self._hashes: Dict[str, str] = {
            name: hashlib.sha256(content).hexdigest()
            for name, content in self._payloads.items()
        }
        self._lock = threading.Lock()
        self._last_touched_at: Optional[str] = None
        self._last_touched_file: Optional[str] = None
        self._triggered_files: List[str] = []
        self._status: str = "Armed"

    @property
    def filenames(self) -> List[str]:
        return list(self._payloads.keys())

    def ensure_honeypots(self) -> int:
        """Create or repair all 5 decoy files inside ./sandbox/.vault and reset state to Armed."""
        with self._lock:
            self.vault_dir.mkdir(parents=True, exist_ok=True)
            for name, content in self._payloads.items():
                target = self.vault_dir / name
                if not target.is_file():
                    target.write_bytes(content)
                else:
                    try:
                        cur = hashlib.sha256(target.read_bytes()).hexdigest()
                        if cur != self._hashes[name]:
                            target.write_bytes(content)
                    except OSError:
                        target.write_bytes(content)
                # Clean any encrypted variant inside .vault
                for ext in (".locked", ".encrypted", ".enc", ".crypt", ".ransom"):
                    enc_p = self.vault_dir / f"{name}{ext}"
                    if enc_p.exists():
                        try:
                            enc_p.unlink()
                        except OSError:
                            pass
            self._status = "Armed"
            self._triggered_files = []
            return len(self._payloads)

    def match_honeypot(self, path_str: str) -> Optional[str]:
        """Return canonical decoy filename if ``path_str`` hits a honeypot or encrypted copy."""
        if not path_str:
            return None
        p = Path(path_str)
        name_lower = p.name.lower()
        for decoy in self._payloads:
            decoy_low = decoy.lower()
            if name_lower == decoy_low or name_lower.startswith(f"{decoy_low}."):
                return decoy
        return None

    def record_touch(self, decoy_name: str, when_iso: Optional[str] = None) -> None:
        ts = when_iso or datetime.now(timezone.utc).isoformat()
        with self._lock:
            self._status = "Triggered"
            self._last_touched_at = ts
            self._last_touched_file = decoy_name
            if decoy_name not in self._triggered_files:
                self._triggered_files.append(decoy_name)

    def scan_for_tampering(self) -> List[str]:
        """Check whether any honeypot was deleted, renamed, or altered on disk."""
        touched: List[str] = []
        with self._lock:
            if not self.vault_dir.exists():
                return []
            for name, expected_hash in self._hashes.items():
                p = self.vault_dir / name
                if not p.is_file():
                    touched.append(name)
                    continue
                try:
                    if hashlib.sha256(p.read_bytes()).hexdigest() != expected_hash:
                        touched.append(name)
                except OSError:
                    touched.append(name)
        return touched

    def get_status(self) -> Dict[str, Any]:
        with self._lock:
            armed = 0
            if self.vault_dir.is_dir():
                for name, expected_hash in self._hashes.items():
                    p = self.vault_dir / name
                    if p.is_file():
                        try:
                            if hashlib.sha256(p.read_bytes()).hexdigest() == expected_hash:
                                armed += 1
                        except OSError:
                            pass
            return {
                "armed_count": armed,
                "total_count": len(self._payloads),
                "status": self._status,
                "last_touched_at": self._last_touched_at,
                "last_touched_file": self._last_touched_file,
                "triggered_files": list(self._triggered_files),
                "files": list(self._payloads.keys()),
                "folder": str(self.vault_dir),
            }
