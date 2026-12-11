"""Shared runtime state for the active ML model artifact, DB bootstrap, and verdict cache."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import joblib
from sqlalchemy.orm import Session

from app.config import ROOT_DIR, get_settings
from app.db.models import ModelVersion
from app.services.cache import VerdictCache

_MODEL_ARTIFACT: dict[str, Any] | None = None
VERDICT_CACHE = VerdictCache(max_entries=5000, ttl_seconds=300)


def _resolve_artifact_path(path_str: str) -> Path:
    p = Path(path_str)
    if not p.is_absolute():
        p = ROOT_DIR / p
    return p


def _ensure_registered_in_db(db: Session, artifact: dict[str, Any], artifact_path: Path) -> None:
    """Register the pre-packaged model in model_versions on a fresh database."""
    version_tag = artifact.get("version_tag") or "v0.2.0-gbdt"
    existing = db.query(ModelVersion).filter(ModelVersion.version_tag == version_tag).first()
    if existing:
        return
    rel_path = str(artifact_path.relative_to(ROOT_DIR)) if artifact_path.is_relative_to(ROOT_DIR) else str(artifact_path)
    has_active = db.query(ModelVersion).filter(ModelVersion.is_active.is_(True)).first() is not None
    db.add(
        ModelVersion(
            version_tag=version_tag,
            algorithm=artifact.get("algorithm", "HistGradientBoostingClassifier"),
            dataset_summary_json=json.dumps(artifact.get("dataset_summary", {})),
            metrics_json=json.dumps(artifact.get("metrics", {})),
            feature_names_json=json.dumps(artifact.get("feature_names", [])),
            artifact_path=rel_path,
            is_active=not has_active,
            notes="Pre-trained release model loaded at startup",
        )
    )
    db.commit()


def load_model_artifact(db: Session | None = None) -> dict[str, Any] | None:
    """Load the active model artifact from DB registry or default settings path."""
    global _MODEL_ARTIFACT

    if db is not None:
        active_mv = db.query(ModelVersion).filter(ModelVersion.is_active.is_(True)).first()
        if active_mv:
            candidate = _resolve_artifact_path(active_mv.artifact_path)
            if candidate.exists():
                _MODEL_ARTIFACT = joblib.load(candidate)
                return _MODEL_ARTIFACT

    settings = get_settings()
    default_path = _resolve_artifact_path(settings.model_path)
    if default_path.exists():
        _MODEL_ARTIFACT = joblib.load(default_path)
        if db is not None:
            _ensure_registered_in_db(db, _MODEL_ARTIFACT, default_path)
    else:
        _MODEL_ARTIFACT = None
    return _MODEL_ARTIFACT


def get_cached_artifact(db: Session | None = None) -> dict[str, Any] | None:
    """Return the currently loaded model artifact, loading if needed."""
    if _MODEL_ARTIFACT is not None:
        return _MODEL_ARTIFACT
    return load_model_artifact(db=db)


def activate_model_version(db: Session, version_tag: str) -> ModelVersion:
    """Set a registered model version as active, reload it into memory, and clear cache."""
    global _MODEL_ARTIFACT

    mv = db.query(ModelVersion).filter(ModelVersion.version_tag == version_tag).first()
    if mv is None:
        raise KeyError(f"Model version '{version_tag}' not found.")

    artifact_file = _resolve_artifact_path(mv.artifact_path)
    if not artifact_file.exists():
        raise FileNotFoundError(f"Model artifact file not found: {artifact_file}")

    db.query(ModelVersion).update({ModelVersion.is_active: False})
    mv.is_active = True
    db.commit()
    db.refresh(mv)

    _MODEL_ARTIFACT = joblib.load(artifact_file)
    VERDICT_CACHE.invalidate_all()
    return mv
