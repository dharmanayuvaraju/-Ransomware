"""Real-time email (SMTP) and Telegram Bot alerting per organization."""

from email.message import EmailMessage
import json
import logging
import smtplib
from typing import List, Optional

import httpx
from sqlalchemy.orm import Session

from sentinel_server.config import get_settings
from sentinel_server.models import Agent, AlertDeliveryLog, Incident, NotificationSetting, Organization

logger = logging.getLogger(__name__)

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def _should_notify(incident_severity: str, min_severity: str) -> bool:
    return SEVERITY_RANK.get(incident_severity, 0) >= SEVERITY_RANK.get(min_severity, 2)


def _send_smtp_email(recipients: List[str], subject: str, body: str) -> tuple[str, str]:
    settings = get_settings()
    if not settings.smtp_enabled or not settings.smtp_host:
        return "skipped", "SMTP disabled or SMTP host not configured on server"
    if not recipients:
        return "skipped", "No email recipients configured for organization"

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = settings.smtp_from
    msg["To"] = ", ".join(recipients)
    msg.set_content(body)

    try:
        with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=10) as client:
            if settings.smtp_use_tls:
                client.starttls()
            if settings.smtp_username:
                client.login(settings.smtp_username, settings.smtp_password)
            client.send_message(msg)
        return "sent", f"Delivered to {len(recipients)} recipient(s)"
    except Exception as exc:
        logger.warning("SMTP dispatch failed: %s", exc)
        return "failed", str(exc)


async def _send_telegram_message(chat_id: str, token_override: str, text: str) -> tuple[str, str]:
    settings = get_settings()
    token = (token_override or settings.telegram_bot_token or "").strip()
    if not chat_id.strip():
        return "skipped", "No Telegram chat_id configured for organization"
    if not token or (not settings.telegram_enabled and not token_override):
        return "skipped", "Telegram disabled or bot token not configured"

    url = f"https://api.telegram.org/bot{token}/sendMessage"
    try:
        async with httpx.AsyncClient(timeout=8.0) as client:
            resp = await client.post(
                url,
                json={"chat_id": chat_id.strip(), "text": text, "disable_web_page_preview": True},
            )
            if resp.status_code == 200:
                return "sent", f"Delivered to chat {chat_id}"
            return "failed", f"Telegram API {resp.status_code}: {resp.text[:200]}"
    except Exception as exc:
        logger.warning("Telegram dispatch failed: %s", exc)
        return "failed", str(exc)


def get_or_create_notification_setting(db: Session, org_id: str) -> NotificationSetting:
    """Return the organization's NotificationSetting, creating defaults if absent."""
    setting = db.query(NotificationSetting).filter(NotificationSetting.organization_id == org_id).first()
    if setting:
        return setting
    setting = NotificationSetting(organization_id=org_id)
    db.add(setting)
    db.commit()
    db.refresh(setting)
    return setting


async def dispatch_incident_alerts(
    db: Session,
    org: Organization,
    agent: Agent,
    incident: Incident,
) -> None:
    """Send email and Telegram alerts according to organization settings and log outcomes."""
    setting = get_or_create_notification_setting(db, org.id)
    if not _should_notify(incident.severity, setting.min_severity):
        return

    features = json.loads(incident.features_json or "{}")
    reasons = json.loads(incident.rule_reasons_json or "[]")
    proc_label = (
        f"{incident.process_name} (PID {incident.process_pid})"
        if incident.process_name and incident.process_pid
        else (incident.process_name or "unknown")
    )
    subject = f"[Sentinel {incident.risk_level.upper()} RISK] Ransomware alert on {agent.hostname} ({org.name})"
    summary = (
        f"SENTINEL EARLY-WARNING ALERT\n"
        f"Organization: {org.name}\n"
        f"Host: {agent.hostname} ({agent.os})\n"
        f"Risk Level: {incident.risk_level} (Score {incident.risk_score}/100 | Severity: {incident.severity.upper()})\n"
        f"Process: {proc_label}\n"
        f"Layer: {incident.detection_layer} | ML Prob: {incident.ml_probability:.2%}\n"
        f"MTTA: {incident.mtta_seconds:.2f}s\n"
        f"Telemetry: {features.get('events_per_sec', 0)} ev/s, "
        f"{features.get('renames_per_sec', 0)} renames/s, "
        f"entropy {features.get('avg_entropy', 0)}, "
        f"ransom notes {features.get('ransom_note_count', 0)}\n"
        f"Reasons: {'; '.join(reasons) if reasons else 'ML behavioural anomaly'}\n"
        f"Incident ID: {incident.id}"
    )

    if setting.email_enabled:
        recipients = json.loads(setting.email_recipients_json or "[]")
        status_str, detail = _send_smtp_email(recipients, subject, summary)
        db.add(
            AlertDeliveryLog(
                organization_id=org.id,
                incident_id=incident.id,
                channel="email",
                recipient=", ".join(recipients) if recipients else "(none)",
                status=status_str,
                detail=detail,
            )
        )

    if setting.telegram_enabled:
        status_str, detail = await _send_telegram_message(
            setting.telegram_chat_id,
            setting.telegram_bot_token_override,
            summary,
        )
        db.add(
            AlertDeliveryLog(
                organization_id=org.id,
                incident_id=incident.id,
                channel="telegram",
                recipient=setting.telegram_chat_id or "(none)",
                status=status_str,
                detail=detail,
            )
        )

    db.commit()


async def dispatch_test_alert(db: Session, org: Organization) -> List[AlertDeliveryLog]:
    """Trigger a test alert across enabled notification channels for an organization."""
    setting = get_or_create_notification_setting(db, org.id)
    logs: List[AlertDeliveryLog] = []
    subject = f"[Sentinel Test] Alert connectivity check for {org.name}"
    body = f"This is a test alert from Sentinel Ransomware Early-Warning Platform for organization '{org.name}'."

    if setting.email_enabled:
        recipients = json.loads(setting.email_recipients_json or "[]")
        status_str, detail = _send_smtp_email(recipients, subject, body)
        log = AlertDeliveryLog(
            organization_id=org.id,
            incident_id=None,
            channel="email",
            recipient=", ".join(recipients) if recipients else "(none)",
            status=status_str,
            detail=detail,
        )
        db.add(log)
        logs.append(log)

    if setting.telegram_enabled:
        status_str, detail = await _send_telegram_message(
            setting.telegram_chat_id,
            setting.telegram_bot_token_override,
            body,
        )
        log = AlertDeliveryLog(
            organization_id=org.id,
            incident_id=None,
            channel="telegram",
            recipient=setting.telegram_chat_id or "(none)",
            status=status_str,
            detail=detail,
        )
        db.add(log)
        logs.append(log)

    db.commit()
    for item in logs:
        db.refresh(item)
    return logs
