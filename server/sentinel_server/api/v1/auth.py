"""Authentication endpoints: signup, login, and user profile."""

import re
import uuid

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from sentinel_server.database import get_db
from sentinel_server.models import NotificationSetting, Organization, OrganizationMembership, User
from sentinel_server.schemas import (
    AuthResponse,
    LoginRequest,
    OrganizationSummary,
    SignupRequest,
    UserProfile,
)
from sentinel_server.security import (
    create_access_token,
    get_current_user,
    hash_password,
    verify_password,
)

router = APIRouter(prefix="/auth", tags=["Auth"])


def _slugify(name: str) -> str:
    base = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-") or "org"
    return f"{base}-{uuid.uuid4().hex[:6]}"


def build_user_profile(db: Session, user: User) -> UserProfile:
    memberships = (
        db.query(OrganizationMembership, Organization)
        .join(Organization, Organization.id == OrganizationMembership.organization_id)
        .filter(OrganizationMembership.user_id == user.id)
        .order_by(OrganizationMembership.created_at.asc())
        .all()
    )
    orgs = [
        OrganizationSummary(
            id=org.id,
            name=org.name,
            slug=org.slug,
            role=mem.role,  # type: ignore[arg-type]
            created_at=org.created_at,
        )
        for mem, org in memberships
    ]
    return UserProfile(id=user.id, email=user.email, full_name=user.full_name, organizations=orgs)


@router.post("/signup", response_model=AuthResponse, status_code=status.HTTP_201_CREATED)
def signup(payload: SignupRequest, db: Session = Depends(get_db)):
    existing = db.query(User).filter(User.email == payload.email.lower()).first()
    if existing:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Email is already registered")

    user = User(
        email=payload.email.lower(),
        full_name=payload.full_name.strip(),
        password_hash=hash_password(payload.password),
    )
    org = Organization(
        name=payload.organization_name.strip(),
        slug=_slugify(payload.organization_name),
    )
    db.add(user)
    db.add(org)
    db.flush()

    membership = OrganizationMembership(organization_id=org.id, user_id=user.id, role="owner")
    notif = NotificationSetting(organization_id=org.id)
    db.add(membership)
    db.add(notif)
    db.commit()
    db.refresh(user)

    token = create_access_token(user.id, user.email)
    return AuthResponse(access_token=token, user=build_user_profile(db, user))


@router.post("/login", response_model=AuthResponse)
def login(payload: LoginRequest, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.email == payload.email.lower()).first()
    if not user or not verify_password(payload.password, user.password_hash):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid email or password")
    if not user.is_active:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Account is disabled")

    token = create_access_token(user.id, user.email)
    return AuthResponse(access_token=token, user=build_user_profile(db, user))


@router.get("/me", response_model=UserProfile)
def get_me(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return build_user_profile(db, user)
