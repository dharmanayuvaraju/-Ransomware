"""Optional SMTP alert email dispatcher."""

from email.message import EmailMessage
import logging
import smtplib
import threading
from typing import Any, Dict

from config import SentinelConfig

logger = logging.getLogger("sentinel.alerts")


def maybe_send_email_alert(config: SentinelConfig, detection: Dict[str, Any]) -> bool:
    """Send an alert email in a background thread only if SMTP host and recipient are configured."""
    if not config.smtp_host or not config.smtp_to:
        return False

    def _worker() -> None:
        try:
            msg = EmailMessage()
            msg["Subject"] = (
                f"[Sentinel {detection.get('risk_level', 'High')}] "
                f"Score {detection.get('risk_score', 0)}/100 ({detection.get('layer', 'both')})"
            )
            msg["From"] = config.smtp_from
            msg["To"] = config.smtp_to
            reasons = "\n - ".join(detection.get("reasons") or ["Behavioural anomaly threshold exceeded"])
            proc = f"{detection.get('process_name') or 'unknown'} (PID {detection.get('pid') or 'N/A'})"
            actions = "; ".join(
                (detection.get("response_actions") or {}).get("actions_taken") or ["Alert logged"]
            )
            msg.set_content(
                "Sentinel Ransomware Early-Warning Alert\n"
                "=======================================\n"
                f"Timestamp   : {detection.get('ts', '')}\n"
                f"Risk Level  : {detection.get('risk_level', 'High')} ({detection.get('risk_score', 0)}/100)\n"
                f"Layer       : {detection.get('layer', '')}\n"
                f"Process     : {proc}\n"
                f"Signals:\n - {reasons}\n"
                f"Containment : {actions}\n"
            )
            with smtplib.SMTP(config.smtp_host, config.smtp_port, timeout=6) as smtp:
                smtp.ehlo()
                try:
                    smtp.starttls()
                except smtplib.SMTPException:
                    pass
                if config.smtp_username and config.smtp_password:
                    smtp.login(config.smtp_username, config.smtp_password)
                smtp.send_message(msg)
            logger.info("Alert email dispatched to %s via %s:%d", config.smtp_to, config.smtp_host, config.smtp_port)
        except Exception as exc:
            logger.warning("Optional SMTP alert failed (non-fatal): %s", exc)

    threading.Thread(target=_worker, daemon=True, name="sentinel-smtp").start()
    return True
