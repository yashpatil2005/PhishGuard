"""Package the Chromium Manifest V3 extension directory into a distributable zip archive."""

from __future__ import annotations

import json
import zipfile
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
EXT_DIR = ROOT_DIR / "extension"
DIST_DIR = ROOT_DIR / "dist"


def package_extension() -> Path:
    manifest = json.loads((EXT_DIR / "manifest.json").read_text(encoding="utf-8"))
    version = manifest.get("version", "0.3.0")
    DIST_DIR.mkdir(parents=True, exist_ok=True)
    out_zip = DIST_DIR / f"phishguard-extension-v{version}.zip"

    with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for file_path in sorted(EXT_DIR.rglob("*")):
            if file_path.is_file() and not file_path.name.startswith("."):
                arcname = file_path.relative_to(EXT_DIR)
                zf.write(file_path, arcname=str(arcname))
    return out_zip


if __name__ == "__main__":
    archive = package_extension()
    print(f"Packaged extension: {archive}")
