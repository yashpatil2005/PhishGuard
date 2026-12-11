"""API key authentication, sliding-window rate limiting, input validation, and optional admin auth."""

from __future__ import annotations

import hmac
import math
import re
import threading
import time
from collections import defaultdict, deque
from urllib.parse import urlparse

from fastapi import Depends, Header, HTTPException, Request, status
from fastapi.security import HTTPBasic, HTTPBasicCredentials

from app.config import get_settings

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_basic_security = HTTPBasic(auto_error=False)


class SlidingWindowRateLimiter:
    """Thread-safe in-memory sliding-window rate limiter."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._buckets: dict[str, deque[float]] = defaultdict(deque)

    def check(self, key: str, limit: int, window_seconds: int) -> tuple[bool, int]:
        """Record a request if under limit; otherwise return (False, retry_after_seconds)."""
        if limit <= 0 or window_seconds <= 0:
            return True, 0
        now = time.monotonic()
        cutoff = now - window_seconds
        with self._lock:
            q = self._buckets[key]
            while q and q[0] <= cutoff:
                q.popleft()
            if len(q) >= limit:
                retry_after = max(1, math.ceil(window_seconds - (now - q[0])))
                return False, retry_after
            q.append(now)
            return True, 0

    def reset(self) -> None:
        """Clear all rate limit buckets (useful in tests)."""
        with self._lock:
            self._buckets.clear()


RATE_LIMITER = SlidingWindowRateLimiter()


def _extract_candidate_key(x_api_key: str | None, authorization: str | None) -> str | None:
    if x_api_key:
        return x_api_key.strip()
    if authorization and authorization.lower().startswith("bearer "):
        return authorization[7:].strip()
    return None


def require_api_key_dep(
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    authorization: str | None = Header(default=None, alias="Authorization"),
) -> str:
    """Validate X-API-Key (or Bearer token) against configured API_KEY(s)."""
    settings = get_settings()
    if not settings.require_api_key:
        return "auth-disabled"

    candidate = _extract_candidate_key(x_api_key, authorization)
    valid_keys = [k.strip() for k in settings.api_key.split(",") if k.strip()]
    if not candidate or not valid_keys:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or invalid API key. Provide a valid X-API-Key header.",
        )

    if not any(hmac.compare_digest(candidate, valid) for valid in valid_keys):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid API key.",
        )
    return candidate


def rate_limit_dep(
    request: Request,
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
) -> None:
    """Enforce per-client/key sliding-window rate limit."""
    settings = get_settings()
    client_host = request.client.host if request.client else "unknown"
    bucket_key = f"{client_host}:{(x_api_key or 'anon')[:12]}"
    allowed, retry_after = RATE_LIMITER.check(
        key=bucket_key,
        limit=settings.rate_limit_requests,
        window_seconds=settings.rate_limit_window_seconds,
    )
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Rate limit exceeded ({settings.rate_limit_requests} requests per {settings.rate_limit_window_seconds}s).",
            headers={"Retry-After": str(retry_after)},
        )


def optional_admin_auth_dep(
    credentials: HTTPBasicCredentials | None = Depends(_basic_security),
) -> str:
    """Protect /admin endpoints with HTTP Basic Auth when ADMIN_AUTH_ENABLED=true."""
    settings = get_settings()
    if not settings.admin_auth_enabled:
        return settings.admin_username

    if credentials is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Admin authentication required.",
            headers={"WWW-Authenticate": "Basic"},
        )

    user_ok = hmac.compare_digest(credentials.username, settings.admin_username)
    pass_ok = hmac.compare_digest(credentials.password, settings.admin_password)
    if not (user_ok and pass_ok):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid admin credentials.",
            headers={"WWW-Authenticate": "Basic"},
        )
    return credentials.username


def validate_url_input(raw_url: str) -> str:
    """Validate incoming URL string against length, control-char, and scheme rules."""
    cleaned = raw_url.strip()
    if not cleaned or len(cleaned) > 2048:
        raise ValueError("URL must be between 4 and 2048 characters.")
    if _CONTROL_CHAR_RE.search(cleaned) or any(ch.isspace() for ch in cleaned):
        raise ValueError("URL contains invalid whitespace or control characters.")

    candidate = cleaned if "://" in cleaned else f"http://{cleaned}"
    parsed = urlparse(candidate)
    if parsed.scheme.lower() not in {"http", "https"}:
        raise ValueError("Only http:// and https:// URLs are supported.")
    if not parsed.hostname or "." not in parsed.hostname:
        # Allow IPv4/localhost only as valid host check? IPv4 has '.', reject bare words without '.'
        raise ValueError("URL must contain a valid hostname.")
    return cleaned
