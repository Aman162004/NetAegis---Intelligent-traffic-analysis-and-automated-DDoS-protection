"""Rate limiter policy tracker for adaptive traffic throttling."""

from __future__ import annotations

import time
from datetime import datetime, timezone
from threading import Lock
from typing import Any


class RateLimiter:
    """Tracks temporary per-IP rate limits with TTL expiry."""

    def __init__(self, packets_per_second: int = 50, burst: int = 100) -> None:
        self.packets_per_second = packets_per_second
        self.burst = burst
        self._active: dict[str, dict[str, Any]] = {}
        self._lock = Lock()

    def apply(
        self,
        ip: str,
        ttl_seconds: int = 180,
        pps_limit: int | None = None,
        now: float | None = None,
    ) -> dict[str, Any]:
        ts = now if now is not None else time.time()
        limit = pps_limit or self.packets_per_second
        expires = ts + ttl_seconds
        entry = {
            "ip": ip,
            "pps_limit": limit,
            "burst": self.burst,
            "applied_at": datetime.fromtimestamp(ts, tz=timezone.utc).isoformat(),
            "expires_at": datetime.fromtimestamp(expires, tz=timezone.utc).isoformat(),
            "expires_at_epoch": expires,
        }
        with self._lock:
            self._active[ip] = entry
        return dict(entry)

    def remove(self, ip: str) -> bool:
        with self._lock:
            return self._active.pop(ip, None) is not None

    def list_active(self, now: float | None = None) -> list[dict[str, Any]]:
        ts = now if now is not None else time.time()
        with self._lock:
            for ip, entry in list(self._active.items()):
                if entry["expires_at_epoch"] <= ts:
                    self._active.pop(ip, None)
            return [dict(v) for v in self._active.values()]
