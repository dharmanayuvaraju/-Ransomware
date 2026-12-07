"""Model artifact registry helpers for distributing trained Random Forest models."""

import json
from pathlib import Path
from typing import Optional

from sentinel_server.config import get_settings
from sentinel_server.schemas import ModelMetadataOut


def get_model_artifact_path(version: Optional[str] = None) -> Optional[Path]:
    """Return path to the requested or latest model.pkl artifact if it exists."""
    settings = get_settings()
    model_dir = settings.model_dir
    if version:
        versioned = model_dir / f"model_{version}.pkl"
        if versioned.is_file():
            return versioned
    latest = model_dir / "model.pkl"
    if latest.is_file():
        return latest
    return None


def get_model_metadata() -> Optional[ModelMetadataOut]:
    """Load model_metadata.json describing the active Random Forest classifier."""
    settings = get_settings()
    meta_path = settings.model_dir / "model_metadata.json"
    if not meta_path.is_file():
        return None
    data = json.loads(meta_path.read_text(encoding="utf-8"))
    return ModelMetadataOut(**data)


def get_feature_importance_chart_path() -> Optional[Path]:
    """Return path to the generated feature importance PNG chart if present."""
    settings = get_settings()
    chart = settings.model_dir / "feature_importance.png"
    return chart if chart.is_file() else None
