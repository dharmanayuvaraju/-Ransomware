"""Per-organization alerting settings and delivery log endpoints."""

import json
from typing import List

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from sentinel_server.config import get_settings
from sentinel_server.database import get_db
from sentinel_server.models import AlertDeliveryLog
from sentinel_server.schemas import (
    AlertDeliveryLogOut,
    NotificationSettingOut,
    UpdateNotificationSettingRequest,
)
from sentinel_server.security import OrgContext, get_org_context, require_role
from sentinel_server.services.alerting import (
    dispatch_test_alert,
    get_or_create_notification_setting,
)

router = APIRouter(prefix="/notifications", tags=["Notifications"])


def _to_setting_out(setting) -> NotificationSettingOut:
    app_settings = get_settings()
    return NotificationSettingOut(
        email_enabled=setting.email_enabled,
        email_recipients=json.loads(setting.email_recipients_json or "[]"),
        telegram_enabled=setting.telegram_enabled,
        telegram_chat_id=setting.telegram_chat_id or "",
        has_bot_token_override=bool(setting.telegram_bot_token_override),
        min_severity=setting.min_severity,  # type: ignore[arg-type]
        smtp_server_configured=bool(app_settings.smtp_enabled and app_settings.smtp_host),
        telegram_server_configured=bool(app_settings.telegram_enabled and app_settings.telegram_bot_token),
    )


@router.get("", response_model=NotificationSettingOut)
def get_notification_settings(
    ctx: OrgContext = Depends(get_org_context),
    db: Session = Depends(get_db),
):
    setting = get_or_create_notification_setting(db, ctx.org_id)
    return _to_setting_out(setting)


@router.put("", response_model=NotificationSettingOut)
def update_notification_settings(
    payload: UpdateNotificationSettingRequest,
    ctx: OrgContext = Depends(require_role("owner", "admin")),
    db: Session = Depends(get_db),
):
    setting = get_or_create_notification_setting(db, ctx.org_id)
    setting.email_enabled = payload.email_enabled
    setting.email_recipients_json = json.dumps([str(e) for e in payload.email_recipients])
    setting.telegram_enabled = payload.telegram_enabled
    setting.telegram_chat_id = payload.telegram_chat_id.strip()
    if payload.telegram_bot_token_override is not None:
        setting.telegram_bot_token_override = payload.telegram_bot_token_override.strip()
    setting.min_severity = payload.min_severity
    db.commit()
    db.refresh(setting)
    return _to_setting_out(setting)


@router.post("/test", response_model=List[AlertDeliveryLogOut])
async def send_test_notification(
    ctx: OrgContext = Depends(require_role("owner", "admin")),
    db: Session = Depends(get_db),
):
    logs = await dispatch_test_alert(db, ctx.organization)
    return [
        AlertDeliveryLogOut(
            id=l.id,
            incident_id=l.incident_id,
            channel=l.channel,
            recipient=l.recipient,
            status=l.status,
            detail=l.detail,
            created_at=l.created_at,
        )
        for l in logs
    ]


@router.get("/logs", response_model=List[AlertDeliveryLogOut])
def list_alert_delivery_logs(
    ctx: OrgContext = Depends(get_org_context),
    db: Session = Depends(get_db),
):
    logs = (
        db.query(AlertDeliveryLog)
        .filter(AlertDeliveryLog.organization_id == ctx.org_id)
        .order_by(AlertDeliveryLog.created_at.desc())
        .limit(50)
        .all()
    )
    return [
        AlertDeliveryLogOut(
            id=l.id,
            incident_id=l.incident_id,
            channel=l.channel,
            recipient=l.recipient,
            status=l.status,
            detail=l.detail,
            created_at=l.created_at,
        )
        for l in logs
    ]
