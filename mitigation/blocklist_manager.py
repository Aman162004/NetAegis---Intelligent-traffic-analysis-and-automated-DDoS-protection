"""TTL-based temporary blocklist manager with expiry cleanup and idempotency."""

from __future__ import annotations

import time
from datetime import datetime, timezone
from threading import Lock
from typing import Any


class BlocklistManager:
    """Tracks active temporary IP blocks with TTL expiry and extension support."""

    def __init__(self, max_active_blocks: int = 2048, *, auto_expire: bool = True) -> None:
        self.max_active_blocks = max_active_blocks
        self.auto_expire = auto_expire
        self._blocks: dict[str, dict[str, Any]] = {}
        self._lock = Lock()

    def cleanup_expired(self, now: float | None = None) -> list[str]:
        ts = now if now is not None else time.time()
        expired: list[str] = []
        with self._lock:
            for ip, entry in list(self._blocks.items()):
                if entry["expires_at_epoch"] <= ts:
                    expired.append(ip)
                    self._blocks.pop(ip, None)
        return expired

    def expired_targets(self) -> list[str]:
        now = time.time()
        with self._lock:
            return [ip for ip, item in self._blocks.items() if item["expires_at_epoch"] <= now]

    def is_blocked(self, ip: str, now: float | None = None) -> bool:
        if self.auto_expire:
            self.cleanup_expired(now=now)
        with self._lock:
            return ip in self._blocks

    def add_or_extend(
        self,
        ip: str,
        ttl_seconds: int,
        reason: str,
        incident_id: str | None = None,
        mode: str = "dry_run",
        now: float | None = None,
    ) -> tuple[str, dict[str, Any]]:
        """Add new block or extend existing block; returns ('TEMPORARY_BLOCK'|'EXTEND_BLOCK'|'CAPACITY_REACHED', record)."""
        ts = now if now is not None else time.time()
        if self.auto_expire:
            self.cleanup_expired(now=ts)
        with self._lock:
            if ip in self._blocks:
                entry = self._blocks[ip]
                entry["expires_at_epoch"] = max(entry["expires_at_epoch"], ts) + ttl_seconds
                entry["expires_at"] = datetime.fromtimestamp(
                    entry["expires_at_epoch"], tz=timezone.utc
                ).isoformat()
                entry["ttl_seconds"] += ttl_seconds
                entry["extensions"] += 1
                entry["reason"] = reason
                if incident_id:
                    entry["incident_id"] = incident_id
                return "EXTEND_BLOCK", dict(entry)

            if len(self._blocks) >= self.max_active_blocks:
                return "CAPACITY_REACHED", {}

            expires_epoch = ts + ttl_seconds
            entry = {
                "ip": ip,
                "blocked_at": datetime.fromtimestamp(ts, tz=timezone.utc).isoformat(),
                "expires_at": datetime.fromtimestamp(expires_epoch, tz=timezone.utc).isoformat(),
                "expires_at_epoch": expires_epoch,
                "ttl_seconds": ttl_seconds,
                "reason": reason,
                "incident_id": incident_id,
                "mode": mode,
                "extensions": 0,
            }
            self._blocks[ip] = entry
            return "TEMPORARY_BLOCK", dict(entry)

    def remove(self, ip: str) -> bool:
        with self._lock:
            return self._blocks.pop(ip, None) is not None

    def list_active(self, now: float | None = None) -> list[dict[str, Any]]:
        if self.auto_expire:
            self.cleanup_expired(now=now)
        with self._lock:
            return [dict(v) for v in self._blocks.values()]

    def clear(self) -> list[str]:
        with self._lock:
            ips = list(self._blocks.keys())
            self._blocks.clear()
            return ips
