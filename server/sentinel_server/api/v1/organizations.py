"""Multi-tenant organization and team membership management endpoints."""

import re
from typing import List
import uuid

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from sentinel_server.database import get_db
from sentinel_server.models import NotificationSetting, Organization, OrganizationMembership, User
from sentinel_server.schemas import (
    CreateOrganizationRequest,
    InviteMemberRequest,
    OrganizationSummary,
    TeamMemberOut,
    UpdateMemberRoleRequest,
)
from sentinel_server.security import (
    OrgContext,
    get_current_user,
    get_org_context,
    hash_password,
    require_role,
)

router = APIRouter(prefix="/organizations", tags=["Organizations"])


def _slugify(name: str) -> str:
    base = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-") or "org"
    return f"{base}-{uuid.uuid4().hex[:6]}"


@router.get("", response_model=List[OrganizationSummary])
def list_my_organizations(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    rows = (
        db.query(OrganizationMembership, Organization)
        .join(Organization, Organization.id == OrganizationMembership.organization_id)
        .filter(OrganizationMembership.user_id == user.id)
        .order_by(OrganizationMembership.created_at.asc())
        .all()
    )
    return [
        OrganizationSummary(
            id=org.id,
            name=org.name,
            slug=org.slug,
            role=mem.role,  # type: ignore[arg-type]
            created_at=org.created_at,
        )
        for mem, org in rows
    ]


@router.post("", response_model=OrganizationSummary, status_code=status.HTTP_201_CREATED)
def create_organization(
    payload: CreateOrganizationRequest,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    org = Organization(name=payload.name.strip(), slug=_slugify(payload.name))
    db.add(org)
    db.flush()
    mem = OrganizationMembership(organization_id=org.id, user_id=user.id, role="owner")
    notif = NotificationSetting(organization_id=org.id)
    db.add(mem)
    db.add(notif)
    db.commit()
    db.refresh(org)
    return OrganizationSummary(
        id=org.id,
        name=org.name,
        slug=org.slug,
        role="owner",
        created_at=org.created_at,
    )


@router.get("/members", response_model=List[TeamMemberOut])
def list_members(ctx: OrgContext = Depends(get_org_context), db: Session = Depends(get_db)):
    rows = (
        db.query(OrganizationMembership, User)
        .join(User, User.id == OrganizationMembership.user_id)
        .filter(OrganizationMembership.organization_id == ctx.org_id)
        .order_by(OrganizationMembership.created_at.asc())
        .all()
    )
    return [
        TeamMemberOut(
            user_id=user.id,
            email=user.email,
            full_name=user.full_name,
            role=mem.role,  # type: ignore[arg-type]
            joined_at=mem.created_at,
        )
        for mem, user in rows
    ]


@router.post("/members", response_model=TeamMemberOut, status_code=status.HTTP_201_CREATED)
def invite_or_add_member(
    payload: InviteMemberRequest,
    ctx: OrgContext = Depends(require_role("owner", "admin")),
    db: Session = Depends(get_db),
):
    if payload.role == "owner" and ctx.role != "owner":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only an organization owner can assign the owner role",
        )

    email = payload.email.lower()
    user = db.query(User).filter(User.email == email).first()
    if not user:
        if not payload.password or not payload.full_name:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="New user requires full_name and password (>= 8 chars) to provision account",
            )
        user = User(
            email=email,
            full_name=payload.full_name.strip(),
            password_hash=hash_password(payload.password),
        )
        db.add(user)
        db.flush()

    existing = (
        db.query(OrganizationMembership)
        .filter(
            OrganizationMembership.organization_id == ctx.org_id,
            OrganizationMembership.user_id == user.id,
        )
        .first()
    )
    if existing:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="User is already a member of this organization")

    mem = OrganizationMembership(organization_id=ctx.org_id, user_id=user.id, role=payload.role)
    db.add(mem)
    db.commit()
    db.refresh(mem)

    return TeamMemberOut(
        user_id=user.id,
        email=user.email,
        full_name=user.full_name,
        role=mem.role,  # type: ignore[arg-type]
        joined_at=mem.created_at,
    )


@router.patch("/members/{target_user_id}", response_model=TeamMemberOut)
def update_member_role(
    target_user_id: str,
    payload: UpdateMemberRoleRequest,
    ctx: OrgContext = Depends(require_role("owner")),
    db: Session = Depends(get_db),
):
    mem = (
        db.query(OrganizationMembership)
        .filter(
            OrganizationMembership.organization_id == ctx.org_id,
            OrganizationMembership.user_id == target_user_id,
        )
        .first()
    )
    if not mem:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Member not found")
    if target_user_id == ctx.user.id and payload.role != "owner":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Owners cannot demote themselves without transferring ownership",
        )

    mem.role = payload.role
    db.commit()
    db.refresh(mem)
    user = db.query(User).filter(User.id == target_user_id).first()
    return TeamMemberOut(
        user_id=user.id,  # type: ignore[union-attr]
        email=user.email,  # type: ignore[union-attr]
        full_name=user.full_name,  # type: ignore[union-attr]
        role=mem.role,  # type: ignore[arg-type]
        joined_at=mem.created_at,
    )


@router.delete("/members/{target_user_id}", status_code=status.HTTP_204_NO_CONTENT)
def remove_member(
    target_user_id: str,
    ctx: OrgContext = Depends(require_role("owner", "admin")),
    db: Session = Depends(get_db),
):
    mem = (
        db.query(OrganizationMembership)
        .filter(
            OrganizationMembership.organization_id == ctx.org_id,
            OrganizationMembership.user_id == target_user_id,
        )
        .first()
    )
    if not mem:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Member not found")
    if mem.role == "owner" and ctx.role != "owner":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Admins cannot remove an owner")
    if target_user_id == ctx.user.id:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Cannot remove yourself")

    db.delete(mem)
    db.commit()
