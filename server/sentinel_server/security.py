"""Password hashing, JWT session handling, API key auth, and RBAC dependencies."""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import secrets
from typing import Callable, Optional

import bcrypt
from fastapi import Depends, Header, HTTPException, Query, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
import jwt
from sqlalchemy.orm import Session

from sentinel_server.config import get_settings
from sentinel_server.database import get_db
from sentinel_server.models import Agent, Organization, OrganizationMembership, User

bearer_scheme = HTTPBearer(auto_error=False)


def hash_password(plain_password: str) -> str:
    """Hash a password with bcrypt."""
    salt = bcrypt.gensalt(rounds=12)
    return bcrypt.hashpw(plain_password.encode("utf-8"), salt).decode("utf-8")


def verify_password(plain_password: str, password_hash: str) -> bool:
    """Verify a plaintext password against a stored bcrypt hash."""
    try:
        return bcrypt.checkpw(plain_password.encode("utf-8"), password_hash.encode("utf-8"))
    except ValueError:
        return False


def hash_secret_token(raw_token: str) -> str:
    """Return SHA-256 hex digest of an enrollment key or agent API key."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def generate_api_token(prefix: str) -> str:
    """Generate a high-entropy prefixed token."""
    return f"{prefix}_{secrets.token_urlsafe(28)}"


def create_access_token(user_id: str, email: str) -> str:
    """Issue a signed JWT session token."""
    settings = get_settings()
    now = datetime.now(timezone.utc)
    payload = {
        "sub": user_id,
        "email": email,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=settings.jwt_expire_minutes)).timestamp()),
    }
    return jwt.encode(payload, settings.jwt_secret, algorithm=settings.jwt_algorithm)


def decode_access_token(token: str) -> dict:
    """Decode and validate a JWT session token."""
    settings = get_settings()
    try:
        return jwt.decode(token, settings.jwt_secret, algorithms=[settings.jwt_algorithm])
    except jwt.ExpiredSignatureError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session expired") from exc
    except jwt.InvalidTokenError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid authentication token") from exc


def get_current_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> User:
    """Resolve authenticated user from Authorization Bearer JWT."""
    if not credentials or credentials.scheme.lower() != "bearer":
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing bearer token")

    payload = decode_access_token(credentials.credentials)
    user_id = payload.get("sub")
    if not user_id:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token subject")

    user = db.query(User).filter(User.id == user_id, User.is_active.is_(True)).first()
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found or inactive")
    return user


@dataclass
class OrgContext:
    """Resolved tenant organization and user's role within that organization."""

    user: User
    organization: Organization
    membership: OrganizationMembership

    @property
    def role(self) -> str:
        return self.membership.role

    @property
    def org_id(self) -> str:
        return self.organization.id


def get_org_context(
    x_organization_id: Optional[str] = Header(default=None, alias="X-Organization-ID"),
    org_id: Optional[str] = Query(default=None),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> OrgContext:
    """Enforce multi-tenant isolation by verifying user membership in the requested org."""
    target_org_id = x_organization_id or org_id

    if target_org_id:
        membership = (
            db.query(OrganizationMembership)
            .filter(
                OrganizationMembership.user_id == user.id,
                OrganizationMembership.organization_id == target_org_id,
            )
            .first()
        )
        if not membership:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Access denied: you are not a member of the requested organization",
            )
    else:
        membership = (
            db.query(OrganizationMembership)
            .filter(OrganizationMembership.user_id == user.id)
            .order_by(OrganizationMembership.created_at.asc())
            .first()
        )
        if not membership:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="User does not belong to any organization",
            )

    org = db.query(Organization).filter(Organization.id == membership.organization_id).first()
    if not org:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Organization not found")

    return OrgContext(user=user, organization=org, membership=membership)


def require_role(*allowed_roles: str) -> Callable[[OrgContext], OrgContext]:
    """Dependency factory enforcing RBAC role checks within the current organization."""

    def _dependency(ctx: OrgContext = Depends(get_org_context)) -> OrgContext:
        if ctx.role not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Insufficient permissions: requires one of {list(allowed_roles)}",
            )
        return ctx

    return _dependency


def get_current_agent(
    x_agent_api_key: Optional[str] = Header(default=None, alias="X-Agent-API-Key"),
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> Agent:
    """Authenticate an endpoint agent via X-Agent-API-Key (or Bearer fallback)."""
    raw_key = x_agent_api_key or (credentials.credentials if credentials else None)
    if not raw_key:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing agent API key")

    digest = hash_secret_token(raw_key)
    agent = db.query(Agent).filter(Agent.api_key_hash == digest).first()
    if not agent:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid agent API key")
    return agent
