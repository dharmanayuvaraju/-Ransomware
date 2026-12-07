"""Model artifact registry helpers for distributing trained Random Forest models."""

import json
from pathlib import Path
from typing import Optional

from sentinel_server.config import get_settings
from sentinel_server.schemas import ModelMetadataOut


def _resolve_model_dir() -> Path:
    """Resolve model artifact directory across repo-root, server/, or env override."""
    settings = get_settings()
    repo_root = Path(__file__).resolve().parents[3]
    candidates = [
        settings.model_dir,
        Path("./models"),
        Path("../models"),
        repo_root / ".sentinel" / "models",
        repo_root / "models",
        repo_root / "server" / "models",
    ]
    for path in candidates:
        if path.is_dir() and ((path / "model.pkl").is_file() or (path / "metrics.json").is_file() or (path / "model_metadata.json").is_file()):
            return path
    return settings.model_dir


def get_model_artifact_path(version: Optional[str] = None) -> Optional[Path]:
    """Return path to the requested or latest model.pkl artifact if it exists."""
    model_dir = _resolve_model_dir()
    if version:
        versioned = model_dir / f"model_{version}.pkl"
        if versioned.is_file():
            return versioned
    latest = model_dir / "model.pkl"
    if latest.is_file():
        return latest
    return None


def get_model_metadata() -> Optional[ModelMetadataOut]:
    """Load metrics.json / model_metadata.json describing the active Random Forest classifier."""
    model_dir = _resolve_model_dir()
    for fname in ("metrics.json", "model_metadata.json"):
        meta_path = model_dir / fname
        if meta_path.is_file():
            data = json.loads(meta_path.read_text(encoding="utf-8"))
            return ModelMetadataOut(**data)
    return None


def get_feature_importance_chart_path() -> Optional[Path]:
    """Return path to the generated feature importance PNG chart if present."""
    chart = _resolve_model_dir() / "feature_importance.png"
    return chart if chart.is_file() else None


def get_confusion_matrix_chart_path() -> Optional[Path]:
    """Return path to the generated confusion matrix PNG heatmap if present."""
    chart = _resolve_model_dir() / "confusion_matrix.png"
    return chart if chart.is_file() else None
