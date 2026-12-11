"""Day 5 tests: sample dataset evaluation, README/CHANGELOG completeness, and release zip."""

import zipfile
from pathlib import Path

import pandas as pd

from app.config import get_settings
from app.scripts.build_release import build_release_zip
from app.scripts.evaluate_sample import evaluate_offline_model

ROOT_DIR = Path(__file__).resolve().parent.parent


def test_sample_dataset_evaluation_meets_bar():
    sample_csv = ROOT_DIR / "data" / "processed" / "sample_urls.csv"
    df = pd.read_csv(sample_csv)
    result = evaluate_offline_model(df, model_path=Path(get_settings().model_path))
    assert result["evaluated"] == len(df)
    assert result["f1"] >= 0.92


def test_required_docs_and_release_zip():
    readme = (ROOT_DIR / "README.md").read_text(encoding="utf-8")
    for section in ("Install", "Configure", "Use", "Troubleshooting", "Uninstall"):
        assert section in readme
    assert (ROOT_DIR / "CHANGELOG.md").exists()
    assert (ROOT_DIR / "docs" / "MODEL_CARD.md").exists()

    release_zip = build_release_zip()
    assert release_zip.exists()
    with zipfile.ZipFile(release_zip, "r") as zf:
        names = set(zf.namelist())
        assert "phishguard-v1.0.0/README.md" in names
        assert "phishguard-v1.0.0/CHANGELOG.md" in names
        assert "phishguard-v1.0.0/docker-compose.yml" in names
        assert "phishguard-v1.0.0/models/phishguard_model.joblib" in names
        assert "phishguard-v1.0.0/extension/manifest.json" in names
        assert "phishguard-v1.0.0/dist/phishguard-extension-v0.3.0.zip" in names
