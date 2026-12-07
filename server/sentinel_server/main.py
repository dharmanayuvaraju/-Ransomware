"""FastAPI application entrypoint for the Sentinel Cloud Server."""

from contextlib import asynccontextmanager
import logging
from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from sentinel_server import __version__
from sentinel_server.api.v1.router import api_v1_router
from sentinel_server.config import get_settings
from sentinel_server.database import init_db
from sentinel_server.logging_config import configure_logging
from sentinel_server.rate_limit import RateLimitMiddleware

logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(_: FastAPI):
    settings = get_settings()
    configure_logging(settings.log_level)
    init_db()
    logger.info("Sentinel Cloud Server %s started (env=%s)", __version__, settings.env)
    yield
    logger.info("Sentinel Cloud Server shutting down")


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title="Sentinel — Ransomware Early-Warning Platform",
        description="Multi-tenant endpoint behavioral telemetry, detection, alerting, and SOC API.",
        version=__version__,
        docs_url="/docs",
        redoc_url="/redoc",
        lifespan=lifespan,
    )

    app.add_middleware(RateLimitMiddleware)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    app.include_router(api_v1_router)

    @app.get("/health", tags=["Health"])
    def healthcheck():
        return {"status": "ok", "version": __version__}

    static_dir: Path = settings.static_dir
    if static_dir.is_dir() and (static_dir / "index.html").is_file():
        assets_dir = static_dir / "assets"
        if assets_dir.is_dir():
            app.mount("/assets", StaticFiles(directory=assets_dir), name="assets")

        @app.get("/{full_path:path}", include_in_schema=False)
        def serve_spa(full_path: str):
            candidate = (static_dir / full_path).resolve()
            if full_path and candidate.is_file() and candidate.is_relative_to(static_dir.resolve()):
                return FileResponse(candidate)
            return FileResponse(static_dir / "index.html")

    return app


app = create_app()
