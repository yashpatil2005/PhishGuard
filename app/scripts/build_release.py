"""Build the versioned PhishGuard release zip artifact containing source, model, sample data, and docs."""

from __future__ import annotations

import zipfile
from pathlib import Path

from app.scripts.package_extension import package_extension

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
RELEASE_VERSION = "1.0.0"

INCLUDE_FILES = [
    "README.md",
    "CHANGELOG.md",
    ".env.example",
    ".dockerignore",
    "requirements.txt",
    "Dockerfile",
    "Dockerfile.sandbox",
    "docker-compose.yml",
    "models/phishguard_model.joblib",
    "data/processed/sample_urls.csv",
    "data/processed/urls_dataset.csv",
    "data/raw/.gitkeep",
]

INCLUDE_DIRS = [
    "app",
    "docs",
    "examples",
    "extension",
    "tests",
]

EXCLUDE_PARTS = {"__pycache__", ".pytest_cache", ".venv", ".git"}
EXCLUDE_SUFFIXES = {".pyc", ".pyo", ".db", ".sqlite", ".sqlite3"}


def build_release_zip(version: str = RELEASE_VERSION) -> Path:
    ext_zip = package_extension()
    dist_dir = ROOT_DIR / "dist"
    dist_dir.mkdir(parents=True, exist_ok=True)
    out_zip = dist_dir / f"phishguard-v{version}.zip"
    prefix = f"phishguard-v{version}"

    with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for rel in INCLUDE_FILES:
            fp = ROOT_DIR / rel
            if fp.exists():
                zf.write(fp, arcname=f"{prefix}/{rel}")

        # Include packaged extension zip inside dist/
        zf.write(ext_zip, arcname=f"{prefix}/dist/{ext_zip.name}")

        for dir_name in INCLUDE_DIRS:
            base = ROOT_DIR / dir_name
            if not base.exists():
                continue
            for fp in sorted(base.rglob("*")):
                if not fp.is_file():
                    continue
                if any(part in EXCLUDE_PARTS for part in fp.parts):
                    continue
                if fp.suffix in EXCLUDE_SUFFIXES:
                    continue
                rel = fp.relative_to(ROOT_DIR).as_posix()
                zf.write(fp, arcname=f"{prefix}/{rel}")

    return out_zip


if __name__ == "__main__":
    archive = build_release_zip()
    size_mb = archive.stat().st_size / (1024 * 1024)
    print(f"Built release artifact: {archive} ({size_mb:.2f} MB)")
