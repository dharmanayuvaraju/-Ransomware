"""Pytest fixtures providing an isolated SQLite database and FastAPI TestClient."""

import os
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

SERVER_DIR = Path(__file__).resolve().parent.parent
if str(SERVER_DIR) not in sys.path:
    sys.path.insert(0, str(SERVER_DIR))


@pytest.fixture(scope="function")
def client(tmp_path, monkeypatch):
    db_path = tmp_path / "test_sentinel.db"
    model_dir = tmp_path / "models"
    model_dir.mkdir(parents=True, exist_ok=True)

    monkeypatch.setenv("SENTINEL_DATABASE_URL", f"sqlite:///{db_path}")
    monkeypatch.setenv("SENTINEL_JWT_SECRET", "pytest-jwt-secret-key-at-least-32-chars-long")
    monkeypatch.setenv("SENTINEL_MODEL_DIR", str(model_dir))
    monkeypatch.setenv("SENTINEL_SEED_DEMO", "false")
    monkeypatch.setenv("SENTINEL_RATE_LIMIT_REQUESTS", "1000")
    monkeypatch.setenv("SENTINEL_AUTH_RATE_LIMIT_REQUESTS", "1000")

    from sentinel_server.config import get_settings
    get_settings.cache_clear()

    # Rebind database engine to temp SQLite file
    import sentinel_server.database as db_mod
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    test_engine = create_engine(f"sqlite:///{db_path}", connect_args={"check_same_thread": False})
    db_mod.engine = test_engine
    db_mod.SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=test_engine)

    # Also patch ws module's imported SessionLocal
    import sentinel_server.api.v1.ws as ws_mod
    ws_mod.SessionLocal = db_mod.SessionLocal

    from sentinel_server.rate_limit import rate_limiter
    rate_limiter.reset()

    db_mod.init_db()

    from sentinel_server.main import create_app
    app = create_app()
    with TestClient(app) as tc:
        yield tc

    get_settings.cache_clear()
