"""Shared pytest fixtures and helpers."""

import pytest

from app.api.security import RATE_LIMITER
from app.config import get_settings


@pytest.fixture(autouse=True)
def reset_rate_limiter():
    """Reset in-memory rate-limit buckets before each test."""
    RATE_LIMITER.reset()
    yield
    RATE_LIMITER.reset()


@pytest.fixture
def api_headers() -> dict[str, str]:
    """Return valid X-API-Key headers matching current Settings."""
    return {"X-API-Key": get_settings().api_key}
