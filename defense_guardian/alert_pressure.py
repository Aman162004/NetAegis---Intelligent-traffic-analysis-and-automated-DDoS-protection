"""Alert pressure, duplicate alert rate, queue backlog, and processing latency tracker."""

from __future__ import annotations

from collections import deque
from threading import Lock
from time import time
from typing import Any


class AlertPressure:
    """Tracks incoming alert rate, duplicates, latency, and pending alert queue size."""

    def __init__(self, window_seconds: int = 10, max_queue_size: int = 1000) -> None:
        self.window_seconds = window_seconds
        self.max_queue_size = max_queue_size
        self.events: deque[tuple[float, bool, float]] = deque()
        self._pending_queue_size = 0
        self.lock = Lock()

    def record_alert(self, duplicate: bool = False, latency_ms: float = 0.0) -> None:
        now = time()
        with self.lock:
            self.events.append((now, bool(duplicate), max(float(latency_ms), 0.0)))

    def set_queue_size(self, size: int) -> None:
        with self.lock:
            self._pending_queue_size = max(int(size), 0)

    def _prune_locked(self, now: float) -> None:
        while self.events and now - self.events[0][0] > self.window_seconds:
            self.events.popleft()

    def get_alert_rate(self) -> float:
        now = time()
        with self.lock:
            self._prune_locked(now)
            return round(len(self.events) / max(self.window_seconds, 1), 4)

    def get_metrics(self) -> dict[str, Any]:
        now = time()
        with self.lock:
            self._prune_locked(now)
            total = len(self.events)
            duplicates = sum(1 for _, dup, _ in self.events if dup)
            avg_latency = (
                sum(lat for _, _, lat in self.events) / total if total > 0 else 0.0
            )
            return {
                "alert_count_window": total,
                "alert_rate": round(total / max(self.window_seconds, 1), 4),
                "duplicate_alerts": duplicates,
                "duplicate_rate": round(duplicates / total, 4) if total > 0 else 0.0,
                "avg_latency_ms": round(avg_latency, 3),
                "pending_queue_size": self._pending_queue_size,
                "max_queue_size": self.max_queue_size,
            }
