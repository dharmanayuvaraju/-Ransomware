"""Version 1 API router aggregation."""

from fastapi import APIRouter

from sentinel_server.api.v1 import (
    agents,
    auth,
    enrollment,
    incidents,
    models,
    notifications,
    organizations,
    stats,
    telemetry,
    ws,
)

api_v1_router = APIRouter(prefix="/api/v1")
api_v1_router.include_router(auth.router)
api_v1_router.include_router(organizations.router)
api_v1_router.include_router(enrollment.router)
api_v1_router.include_router(agents.router)
api_v1_router.include_router(telemetry.router)
api_v1_router.include_router(incidents.router)
api_v1_router.include_router(stats.router)
api_v1_router.include_router(notifications.router)
api_v1_router.include_router(models.router)
api_v1_router.include_router(ws.router)
