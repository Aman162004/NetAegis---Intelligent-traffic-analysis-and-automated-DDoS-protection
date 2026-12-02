"""Resource budget tracking and priority-aware action authorization for NetAegis."""

from __future__ import annotations

from collections import defaultdict, deque
from threading import Lock
from time import time
from typing import Any


class DefenseBudget:
    """Enforces sliding-window action budgets and resource priorities across Guardian states."""

    PRIORITY_ORDER = (
        "critical_threat_detection",
        "essential_mitigation",
        "critical_security_audit",
        "high_priority_evidence",
        "routine_analytics",
        "non_essential_dashboard_updates",
    )

    def __init__(self, budgets: dict[str, Any] | None = None) -> None:
        cfg = budgets or {}
        self.limits = {
            "alert": int(cfg.get("alert_budget_per_min", 30)),
            "firewall": int(cfg.get("firewall_budget_per_min", 10)),
            "pcap": int(cfg.get("pcap_budget_per_min", 3)),
            "log": int(cfg.get("log_budget_per_min", 300)),
        }
        self.max_concurrent_pcap = int(cfg.get("max_concurrent_pcap", 1))
        self.pcap_storage_mb_budget = float(cfg.get("pcap_storage_mb", 500.0))
        self.max_alert_queue = int(cfg.get("max_alert_queue", 1000))
        self.cpu_budget_percent = float(cfg.get("cpu_percent", 85.0))
        self.memory_budget_percent = float(cfg.get("memory_percent", 85.0))

        self.window = 60
        self.history: dict[str, deque[float]] = defaultdict(deque)
        self.lock = Lock()

    def allow(self, action: str, mode: str) -> bool:
        if action not in self.limits:
            return False

        if mode == "EMERGENCY" and action in ("firewall", "pcap"):
            return False

        if mode in ("DEGRADED", "GUARDED") and action == "pcap":
            return False

        now = time()

        with self.lock:
            events = self.history[action]
            while events and now - events[0] >= self.window:
                events.popleft()

            limit = self.limits[action]
            if mode in ("DEGRADED", "WATCH", "GUARDED", "RECOVERY"):
                limit = max(1, limit // 2)

            if len(events) >= limit:
                return False

            events.append(now)
            return True

    def get_usage(self) -> dict[str, int]:
        now = time()
        result: dict[str, int] = {}
        with self.lock:
            for action, events in self.history.items():
                while events and now - events[0] >= self.window:
                    events.popleft()
                result[action] = len(events)
        return result

    def summary(self) -> dict[str, Any]:
        return {
            "limits_per_minute": dict(self.limits),
            "usage": self.get_usage(),
            "max_concurrent_pcap": self.max_concurrent_pcap,
            "pcap_storage_mb_budget": self.pcap_storage_mb_budget,
            "max_alert_queue": self.max_alert_queue,
            "cpu_budget_percent": self.cpu_budget_percent,
            "memory_budget_percent": self.memory_budget_percent,
            "priority_order": list(self.PRIORITY_ORDER),
        }
