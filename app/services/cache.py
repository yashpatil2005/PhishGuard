"""Thread-safe in-memory TTL cache for URL verdicts."""

from __future__ import annotations

import threading
import time
from collections import OrderedDict
from dataclasses import dataclass
from typing import Any


@dataclass
class CachedVerdict:
    """Cached verdict payload returned on repeat checks."""

    verdict: str
    score: float
    reasons: list[str]
    features: dict[str, float]
    contributions: list[dict[str, Any]]
    model_version_tag: str | None
    model_version_id: int | None
    expires_at: float


class VerdictCache:
    """Bounded LRU + TTL cache for model verdicts."""

    def __init__(self, max_entries: int = 5000, ttl_seconds: int = 300) -> None:
        self.max_entries = max_entries
        self.ttl_seconds = ttl_seconds
        self._lock = threading.Lock()
        self._store: OrderedDict[tuple[str, str], CachedVerdict] = OrderedDict()
        self._hits = 0
        self._misses = 0

    def get(self, model_version: str, normalized_url: str) -> CachedVerdict | None:
        """Fetch a non-expired entry or return None."""
        key = (model_version, normalized_url)
        now = time.monotonic()
        with self._lock:
            entry = self._store.get(key)
            if entry is None:
                self._misses += 1
                return None
            if entry.expires_at <= now:
                del self._store[key]
                self._misses += 1
                return None
            self._store.move_to_end(key)
            self._hits += 1
            return entry

    def set(self, model_version: str, normalized_url: str, value: CachedVerdict) -> None:
        """Insert or refresh a verdict entry."""
        key = (model_version, normalized_url)
        with self._lock:
            if key in self._store:
                self._store.move_to_end(key)
            self._store[key] = value
            while len(self._store) > self.max_entries:
                self._store.popitem(last=False)

    def invalidate_all(self) -> None:
        """Clear all cached verdicts (called on allow/block list or model changes)."""
        with self._lock:
            self._store.clear()

    def stats(self) -> dict[str, int]:
        """Return cache telemetry counters."""
        with self._lock:
            return {
                "size": len(self._store),
                "max_entries": self.max_entries,
                "ttl_seconds": self.ttl_seconds,
                "hits": self._hits,
                "misses": self._misses,
            }
