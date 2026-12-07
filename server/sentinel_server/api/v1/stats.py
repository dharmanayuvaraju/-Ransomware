"""Fleet statistics, charts, and MTTA reporting endpoints."""

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from sentinel_server.database import get_db
from sentinel_server.schemas import StatsOverview
from sentinel_server.security import OrgContext, get_org_context
from sentinel_server.services.stats import build_org_stats

router = APIRouter(prefix="/stats", tags=["Stats"])


@router.get("", response_model=StatsOverview)
def get_stats(
    days: int = Query(default=7, ge=1, le=90),
    ctx: OrgContext = Depends(get_org_context),
    db: Session = Depends(get_db),
):
    return build_org_stats(db, ctx.org_id, days=days)
