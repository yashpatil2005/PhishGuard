"""Isolated sandboxed headless Chromium HTTP service (runs in a separate container)."""

from __future__ import annotations

import subprocess
import tempfile

from fastapi import FastAPI
from pydantic import BaseModel, Field

from app.services.sandbox_fetch import find_chromium_binary, validate_public_fetch_target

sandbox_app = FastAPI(title="PhishGuard Browser Sandbox", version="0.1.0")


class InspectRequest(BaseModel):
    url: str = Field(..., min_length=4, max_length=2048)
    timeout_seconds: float = Field(default=6.0, ge=1.0, le=15.0)


@sandbox_app.get("/health")
def sandbox_health() -> dict[str, str]:
    return {"status": "ok", "browser": find_chromium_binary() or "missing"}


@sandbox_app.post("/inspect")
def inspect_url(payload: InspectRequest) -> dict[str, str]:
    try:
        safe_url = validate_public_fetch_target(payload.url)
    except ValueError as exc:
        return {"status": "blocked_ssrf", "error": str(exc), "html": ""}

    binary = find_chromium_binary()
    if not binary:
        return {"status": "unavailable", "error": "Chromium binary not installed in sandbox.", "html": ""}

    try:
        with tempfile.TemporaryDirectory(prefix="pg_sb_") as tmpdir:
            proc = subprocess.run(
                [
                    binary,
                    "--headless=new",
                    "--disable-gpu",
                    "--no-sandbox",
                    "--incognito",
                    "--no-first-run",
                    "--disable-extensions",
                    "--disable-sync",
                    "--disable-background-networking",
                    "--mute-audio",
                    f"--user-data-dir={tmpdir}",
                    "--virtual-time-budget=2500",
                    "--dump-dom",
                    safe_url,
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="ignore",
                timeout=payload.timeout_seconds,
                check=False,
            )
            return {"status": "ok", "html": (proc.stdout or "")[:250_000]}
    except subprocess.TimeoutExpired:
        return {"status": "timeout", "error": f"Timed out after {payload.timeout_seconds}s", "html": ""}
    except Exception as exc:
        return {"status": "error", "error": str(exc), "html": ""}
