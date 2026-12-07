"""Endpoint Tkinter alert popup for immediate local user response on High risk.

Gracefully degrades to a no-op on headless Linux/Docker environments where
Tkinter or a display server is unavailable.
"""

import logging
import os
from pathlib import Path
import sys
import threading
from typing import Callable, List, Optional

from sentinel_agent.process_tracker import stop_process_by_pid
from sentinel_agent.responder import LocalResponder

logger = logging.getLogger(__name__)

_ACTIVE_POPUP_LOCK = threading.Lock()
_POPUP_OPEN = False


def _is_headless() -> bool:
    if sys.platform.startswith("linux") and not os.environ.get("DISPLAY") and not os.environ.get("WAYLAND_DISPLAY"):
        return True
    return False


def show_alert_popup(
    *,
    risk_level: str,
    score: int,
    layer: str,
    process_name: Optional[str],
    pid: Optional[int],
    reasons: List[str],
    watch_path: Path,
    backup_path: Path,
    on_action: Optional[Callable[[str], None]] = None,
) -> bool:
    """Display a non-blocking Tkinter alert popup on High risk if a GUI is available.

    Returns True if the popup thread was launched, False if skipped (headless/no Tk).
    """
    global _POPUP_OPEN

    if _is_headless():
        logger.debug("Headless environment detected; skipping Tkinter popup")
        return False

    try:
        import tkinter as tk
    except Exception:
        logger.debug("Tkinter unavailable; skipping local alert popup")
        return False

    with _ACTIVE_POPUP_LOCK:
        if _POPUP_OPEN:
            return False
        _POPUP_OPEN = True

    def _run_window() -> None:
        global _POPUP_OPEN
        try:
            root = tk.Tk()
            root.title("SENTINEL — Ransomware Early-Warning Alert")
            root.configure(bg="#111827")
            root.geometry("500x340")
            root.attributes("-topmost", True)

            proc_label = f"{process_name} (PID {pid})" if process_name and pid else (process_name or "Unknown process")
            reason_text = "\n".join(f"• {r}" for r in reasons) if reasons else "• Suspicious behavioural burst"

            tk.Label(
                root,
                text=f"⚠ {risk_level.upper()} RISK DETECTED (Score {score}/100)",
                fg="#f87171",
                bg="#111827",
                font=("Segoe UI", 13, "bold"),
                pady=10,
            ).pack(fill="x")

            tk.Label(
                root,
                text=f"Detection Layer: {layer}   |   Process: {proc_label}",
                fg="#fde68a",
                bg="#1e293b",
                font=("Consolas", 10, "bold"),
                pady=6,
                padx=10,
            ).pack(fill="x", padx=14)

            tk.Label(
                root,
                text=reason_text,
                fg="#e2e8f0",
                bg="#111827",
                justify="left",
                wraplength=460,
                font=("Segoe UI", 9),
                pady=10,
                padx=14,
            ).pack(fill="x")

            status_var = tk.StringVar(value="Choose an immediate containment action:")
            tk.Label(
                root,
                textvariable=status_var,
                fg="#38bdf8",
                bg="#111827",
                font=("Segoe UI", 9, "italic"),
                pady=6,
            ).pack(fill="x", padx=14)

            btn_row = tk.Frame(root, bg="#111827", pady=10)
            btn_row.pack()

            def _do_stop() -> None:
                if not pid:
                    status_var.set("No process PID attributed for termination.")
                    return
                ok, msg = stop_process_by_pid(pid, expected_name=process_name)
                status_var.set(msg)
                if on_action:
                    on_action(f"popup_stop_process:{ok}:{msg}")

            def _do_backup() -> None:
                _, copied, errs = LocalResponder().backup_untouched_files(watch_path, backup_path)
                msg = f"Backup Now completed: {copied} clean file(s) saved"
                if errs:
                    msg += f" ({len(errs)} warnings)"
                status_var.set(msg)
                if on_action:
                    on_action(f"popup_backup_now:{msg}")

            def _do_ignore() -> None:
                if on_action:
                    on_action("popup_ignore:User dismissed local alert")
                root.destroy()

            tk.Button(
                btn_row,
                text="Stop Process",
                command=_do_stop,
                bg="#dc2626",
                fg="#ffffff",
                font=("Segoe UI", 9, "bold"),
                padx=12,
                pady=6,
            ).pack(side="left", padx=6)

            tk.Button(
                btn_row,
                text="Backup Now",
                command=_do_backup,
                bg="#0284c7",
                fg="#ffffff",
                font=("Segoe UI", 9, "bold"),
                padx=12,
                pady=6,
            ).pack(side="left", padx=6)

            tk.Button(
                btn_row,
                text="Ignore",
                command=_do_ignore,
                bg="#334155",
                fg="#f1f5f9",
                font=("Segoe UI", 9),
                padx=12,
                pady=6,
            ).pack(side="left", padx=6)

            root.mainloop()
        except Exception as exc:
            logger.debug("Popup could not open (likely headless): %s", exc)
        finally:
            with _ACTIVE_POPUP_LOCK:
                _POPUP_OPEN = False

    threading.Thread(target=_run_window, daemon=True, name="sentinel-popup").start()
    return True
