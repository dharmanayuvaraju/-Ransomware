"""Versioned ML model distribution endpoints for agents and dashboard."""

from typing import Optional

from fastapi import APIRouter, Depends, Header, HTTPException, status
from fastapi.responses import FileResponse
from fastapi.security import HTTPAuthorizationCredentials
from sqlalchemy.orm import Session

from sentinel_server.database import get_db
from sentinel_server.models import Agent, User
from sentinel_server.schemas import ModelMetadataOut
from sentinel_server.security import bearer_scheme, decode_access_token, hash_secret_token
from sentinel_server.services.model_registry import (
    get_confusion_matrix_chart_path,
    get_feature_importance_chart_path,
    get_model_artifact_path,
    get_model_metadata,
)

router = APIRouter(prefix="/models", tags=["ML Models"])


def require_user_or_agent(
    x_agent_api_key: Optional[str] = Header(default=None, alias="X-Agent-API-Key"),
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> None:
    """Allow either an authenticated user JWT or a valid agent API key."""
    if x_agent_api_key:
        agent = db.query(Agent).filter(Agent.api_key_hash == hash_secret_token(x_agent_api_key)).first()
        if agent:
            return
    if credentials and credentials.scheme.lower() == "bearer":
        payload = decode_access_token(credentials.credentials)
        user = db.query(User).filter(User.id == payload.get("sub"), User.is_active.is_(True)).first()
        if user:
            return
    raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required")


@router.get("/latest", response_model=ModelMetadataOut)
def get_latest_model_metadata(_: None = Depends(require_user_or_agent)):
    meta = get_model_metadata()
    if not meta:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No trained ML model artifact found on server. Run train_model.py.",
        )
    return meta


@router.get("/{version}/download")
def download_model_artifact(version: str, _: None = Depends(require_user_or_agent)):
    path = get_model_artifact_path(version=version)
    if not path:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Model artifact not found")
    return FileResponse(path=path, filename="model.pkl", media_type="application/octet-stream")


@router.get("/feature-importance")
def get_feature_importance_chart(_: None = Depends(require_user_or_agent)):
    path = get_feature_importance_chart_path()
    if not path:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Feature importance chart not found")
    return FileResponse(path=path, filename="feature_importance.png", media_type="image/png")


@router.get("/confusion-matrix")
def get_confusion_matrix_chart(_: None = Depends(require_user_or_agent)):
    path = get_confusion_matrix_chart_path()
    if not path:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Confusion matrix chart not found")
    return FileResponse(path=path, filename="confusion_matrix.png", media_type="image/png")
