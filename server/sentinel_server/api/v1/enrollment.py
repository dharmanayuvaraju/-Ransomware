"""Enrollment key management endpoints for onboarding endpoint agents."""

from datetime import datetime, timedelta, timezone
from typing import List

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from sentinel_server.database import get_db
from sentinel_server.models import EnrollmentKey
from sentinel_server.schemas import (
    CreateEnrollmentKeyRequest,
    EnrollmentKeyCreated,
    EnrollmentKeyOut,
)
from sentinel_server.security import (
    OrgContext,
    generate_api_token,
    get_org_context,
    hash_secret_token,
    require_role,
)

router = APIRouter(prefix="/enrollment-keys", tags=["Enrollment Keys"])


@router.get("", response_model=List[EnrollmentKeyOut])
def list_enrollment_keys(ctx: OrgContext = Depends(get_org_context), db: Session = Depends(get_db)):
    keys = (
        db.query(EnrollmentKey)
        .filter(EnrollmentKey.organization_id == ctx.org_id)
        .order_by(EnrollmentKey.created_at.desc())
        .all()
    )
    return [
        EnrollmentKeyOut(
            id=k.id,
            label=k.label,
            key_prefix=k.key_prefix,
            revoked=k.revoked,
            used_count=k.used_count,
            expires_at=k.expires_at,
            created_at=k.created_at,
        )
        for k in keys
    ]


@router.post("", response_model=EnrollmentKeyCreated, status_code=status.HTTP_201_CREATED)
def create_enrollment_key(
    payload: CreateEnrollmentKeyRequest,
    ctx: OrgContext = Depends(require_role("owner", "admin")),
    db: Session = Depends(get_db),
):
    raw_key = generate_api_token("snl_enroll")
    expires_at = (
        datetime.now(timezone.utc) + timedelta(days=payload.expires_in_days)
        if payload.expires_in_days
        else None
    )
    record = EnrollmentKey(
        organization_id=ctx.org_id,
        label=payload.label.strip(),
        key_prefix=raw_key[:16],
        key_hash=hash_secret_token(raw_key),
        created_by_user_id=ctx.user.id,
        expires_at=expires_at,
    )
    db.add(record)
    db.commit()
    db.refresh(record)

    return EnrollmentKeyCreated(
        id=record.id,
        label=record.label,
        key_prefix=record.key_prefix,
        revoked=record.revoked,
        used_count=record.used_count,
        expires_at=record.expires_at,
        created_at=record.created_at,
        raw_key=raw_key,
    )


@router.post("/{key_id}/revoke", response_model=EnrollmentKeyOut)
def revoke_enrollment_key(
    key_id: str,
    ctx: OrgContext = Depends(require_role("owner", "admin")),
    db: Session = Depends(get_db),
):
    record = (
        db.query(EnrollmentKey)
        .filter(EnrollmentKey.id == key_id, EnrollmentKey.organization_id == ctx.org_id)
        .first()
    )
    if not record:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Enrollment key not found")

    record.revoked = True
    db.commit()
    db.refresh(record)
    return EnrollmentKeyOut(
        id=record.id,
        label=record.label,
        key_prefix=record.key_prefix,
        revoked=record.revoked,
        used_count=record.used_count,
        expires_at=record.expires_at,
        created_at=record.created_at,
    )
