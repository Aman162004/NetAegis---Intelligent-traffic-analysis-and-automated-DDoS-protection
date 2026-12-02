"""Integrated Reflexive Defense Guardian engine for NetAegis."""

from __future__ import annotations

import ipaddress
import os
from datetime import datetime, timezone
from collections import deque
from threading import Lock
from time import time
from typing import Any

from dotenv import load_dotenv

from defense_guardian.alert_pressure import AlertPressure
from defense_guardian.dai_calculator import DAICalculator
from defense_guardian.defense_amplification import calculate_dai
from defense_guardian.defense_budget import DefenseBudget
from defense_guardian.defense_state import DefenseStateMachine
from defense_guardian.resource_monitor import get_resource_metrics


class GuardianEngine:
    """Monitors defensive workload, computes DAI, manages operating states, and enforces defense budgets."""

    _EVENT_ALIASES = {
        "firewall": "firewall_change",
        "pcap": "pcap_job",
    }

    def __init__(
        self,
        window_seconds: int | None = None,
        max_events: int | None = None,
        config: dict[str, Any] | None = None,
        pcap_dir: str | None = None,
    ) -> None:
        load_dotenv()
        cfg = config or {}
        thresholds = cfg.get("thresholds", {})
        budgets = cfg.get("budgets", {})

        self.window_seconds = (
            window_seconds
            if window_seconds is not None
            else int(os.getenv("GUARDIAN_WINDOW_SECONDS", str(cfg.get("window_seconds", 10))))
        )
        self.max_events = (
            max_events
            if max_events is not None
            else int(os.getenv("MAX_GUARDIAN_EVENTS", "10000"))
        )
        if self.window_seconds <= 0 or self.max_events <= 0:
            raise ValueError("window_seconds and max_events must be positive")

        self.pcap_dir = pcap_dir
        self.events: deque[dict[str, Any]] = deque()
        self.lock = Lock()

        self.alert_pressure_tracker = AlertPressure(
            window_seconds=self.window_seconds,
            max_queue_size=int(budgets.get("max_alert_queue", os.getenv("MAX_ALERT_QUEUE", "1000"))),
        )
        self.dai_calculator = DAICalculator(
            weights=cfg.get("dai_weights"),
            budgets=budgets,
        )
        self.state_machine = DefenseStateMachine(
            watch_threshold=float(thresholds.get("watch", os.getenv("DAI_WATCH_THRESHOLD", "40"))),
            guarded_threshold=float(thresholds.get("guarded", os.getenv("DAI_GUARDED_THRESHOLD", "70"))),
            recovery_threshold=float(thresholds.get("recovery", os.getenv("DAI_RECOVERY_THRESHOLD", "30"))),
            stable_windows_required=int(cfg.get("recovery_stable_windows", 3)),
            recovery_step_rate=float(cfg.get("recovery_step_rate", 0.25)),
        )
        self.budget = DefenseBudget(budgets=budgets)

        self.mode = "NORMAL"
        self.guardian_state = "NORMAL"
        self.dai = 0.0
        self.last_status: dict[str, Any] = {}
        self._logging_events: deque[float] = deque()
        self._last_processing_latency_ms = 0.0

    def record_event(
        self,
        event_type: str,
        source_ip: str | None = None,
        duplicate: bool = False,
        latency_ms: float = 0.0,
    ) -> None:
        event_type = self._EVENT_ALIASES.get(event_type, event_type)
        if event_type not in {"alert", "firewall_change", "pcap_job", "log_write"}:
            raise ValueError("Invalid event type")

        if source_ip is not None:
            source_ip = str(ipaddress.ip_address(source_ip))

        now = time()
        if event_type == "alert":
            self.alert_pressure_tracker.record_alert(duplicate=duplicate, latency_ms=latency_ms)
        if latency_ms > 0:
            self._last_processing_latency_ms = float(latency_ms)

        with self.lock:
            if event_type == "log_write":
                self._logging_events.append(now)
                while self._logging_events and now - self._logging_events[0] > self.window_seconds:
                    self._logging_events.popleft()
                return

            self.events.append({
                "time": now,
                "type": event_type,
                "source": source_ip,
            })
            while len(self.events) > self.max_events:
                self.events.popleft()

    def set_queue_size(self, queue_size: int) -> None:
        self.alert_pressure_tracker.set_queue_size(queue_size)

    def _snapshot(self) -> list[dict[str, Any]]:
        now = time()
        with self.lock:
            while (
                self.events
                and now - self.events[0]["time"] > self.window_seconds
            ):
                self.events.popleft()
            while (
                self._logging_events
                and now - self._logging_events[0] > self.window_seconds
            ):
                self._logging_events.popleft()
            return list(self.events)

    @staticmethod
    def compute_dai(
        alert_pressure: float,
        rule_churn: float,
        pcap_pressure: float,
        source_churn: float,
        resource_pressure: float,
    ) -> float:
        return calculate_dai(
            alert_pressure,
            rule_churn,
            pcap_pressure,
            resource_pressure,
            source_churn,
        )

    @staticmethod
    def determine_mode(dai: float) -> str:
        if not 0 <= dai <= 100:
            raise ValueError("DAI must be between 0 and 100")
        if dai >= 75:
            return "EMERGENCY"
        if dai >= 45:
            return "DEGRADED"
        return "NORMAL"

    def evaluate_workload(
        self,
        queue_size: int | None = None,
        evidence_storage_mb: float | None = None,
        processing_latency_ms: float | None = None,
        synthetic_resources: dict[str, float] | None = None,
        synthetic_workload: dict[str, float] | None = None,
        adapt: bool = True,
    ) -> dict[str, Any]:
        """Evaluate defensive workload with both legacy metrics and 6-component DAI + state machine."""
        events = self._snapshot()
        alerts = sum(event["type"] == "alert" for event in events)
        firewall_changes = sum(event["type"] == "firewall_change" for event in events)
        pcap_jobs = sum(event["type"] == "pcap_job" for event in events)
        unique_sources = len({
            event["source"]
            for event in events
            if event["source"] is not None
        })

        if queue_size is not None:
            self.set_queue_size(queue_size)
        if processing_latency_ms is not None:
            self._last_processing_latency_ms = float(processing_latency_ms)

        alert_metrics = self.alert_pressure_tracker.get_metrics()
        resources = get_resource_metrics(
            pcap_dir=self.pcap_dir,
            synthetic_override=synthetic_resources,
        )

        alert_pressure = min(alerts / 50, 1.0)
        rule_churn = min(firewall_changes / 20, 1.0)
        pcap_pressure = min(pcap_jobs / 10, 1.0)
        source_churn = min(unique_sources / 100, 1.0)
        resource_pressure = min(
            max(resources["cpu_percent"], resources["memory_percent"]) / 100.0,
            1.0,
        )

        legacy_dai = self.compute_dai(
            alert_pressure,
            rule_churn,
            pcap_pressure,
            source_churn,
            resource_pressure,
        )

        w = synthetic_workload or {}
        measured_alert_rate = float(w.get("alert_rate", alert_metrics["alert_rate"]))
        measured_queue = float(w.get("queue_size", alert_metrics["pending_queue_size"]))
        measured_fw_rate = float(
            w.get("firewall_rate", firewall_changes / max(self.window_seconds, 1))
        )
        measured_evidence_mb = float(
            w.get(
                "evidence_storage_mb",
                evidence_storage_mb
                if evidence_storage_mb is not None
                else resources["pcap_storage_mb"],
            )
        )
        dai_6 = self.dai_calculator.calculate(
            alert_rate=measured_alert_rate,
            queue_size=measured_queue,
            firewall_rate=measured_fw_rate,
            evidence_storage_mb=measured_evidence_mb,
            cpu_percent=float(resources["cpu_percent"]),
            memory_percent=float(resources["memory_percent"]),
        )
        dai_6_score = float(dai_6["dai_score"])
        dai_components = dai_6["components"]
        dominant_component = max(dai_components.items(), key=lambda kv: kv[1])[0]

        state_driver_dai = max(dai_6_score, legacy_dai)
        if adapt:
            sm_info = self.state_machine.update(state_driver_dai, dominant_component=dominant_component)
        else:
            sm_info = {
                "state": self.state_machine.state,
                "reason": "Adaptive Guardian disabled in configuration.",
                "recent_transitions": [],
                "recovery": self.state_machine.recovery.status(),
            }
        policy = self.state_machine.policy_for_state()

        self.dai = legacy_dai
        self.mode = self.determine_mode(legacy_dai) if adapt else "NORMAL"
        self.guardian_state = sm_info["state"]

        defense_budget = {
            "allow_auto_ban": self.mode != "EMERGENCY",
            "allow_pcap_capture": self.mode == "NORMAL" and bool(policy["allow_pcap_capture"]),
            "allow_deep_inspection": self.mode == "NORMAL" and bool(policy["allow_deep_inspection"]),
            "usage": self.budget.get_usage(),
            "limits": dict(self.budget.limits),
            "priority_order": list(self.budget.PRIORITY_ORDER),
        }

        status = {
            "evaluated_at": datetime.now(timezone.utc).isoformat(),
            "dai_weights": dict(self.dai_calculator.weights),
            "state_driver_dai": state_driver_dai,
            "defense_amplification_index": self.dai,
            "dai_score": dai_6_score,
            "mode": self.mode,
            "guardian_state": self.guardian_state,
            "state_reason": sm_info["reason"],
            "recent_transitions": sm_info["recent_transitions"],
            "recovery": sm_info["recovery"],
            "policy": policy,
            "metrics": {
                "alert_pressure": round(alert_pressure, 3),
                "rule_churn": round(rule_churn, 3),
                "pcap_pressure": round(pcap_pressure, 3),
                "source_churn": round(source_churn, 3),
                "resource_pressure": round(resource_pressure, 3),
            },
            "dai_components": dai_components,
            "dai_inputs": {
                "alert_rate": measured_alert_rate,
                "queue_size": measured_queue,
                "firewall_rate": measured_fw_rate,
                "evidence_storage_mb": measured_evidence_mb,
                "cpu_percent": resources["cpu_percent"],
                "memory_percent": resources["memory_percent"],
            },
            "alert_telemetry": {
                **alert_metrics,
                "logging_rate_per_sec": round(
                    len(self._logging_events) / max(self.window_seconds, 1), 3
                ),
                "processing_latency_ms": round(self._last_processing_latency_ms, 3),
            },
            "resources": resources,
            "event_counts": {
                "alerts": alerts,
                "firewall_changes": firewall_changes,
                "pcap_jobs": pcap_jobs,
                "unique_sources": unique_sources,
            },
            "defense_budget": defense_budget,
            "simulation_mode": bool(resources.get("synthetic") or synthetic_workload is not None),
        }
        self.last_status = status
        return status

    def get_status(self) -> dict[str, Any]:
        return self.evaluate_workload()

    def evaluate(self) -> dict[str, Any]:
        return self.get_status()

    def authorize_action(self, action: str) -> bool:
        status = self.get_status()
        budget_flags = status["defense_budget"]
        if action in budget_flags and not budget_flags[action]:
            return False

        aliases = {
            "auto_ban": "alert",
            "firewall_change": "firewall",
            "pcap_job": "pcap",
            "pcap_capture": "pcap",
            "deep_inspection": "pcap",
        }
        budget_action = aliases.get(action, action)
        if action in {"pcap_capture", "deep_inspection"}:
            return bool(budget_flags[f"allow_{action}"]) and self.budget.allow(
                budget_action, status["mode"]
            )
        if action == "auto_ban":
            return bool(budget_flags["allow_auto_ban"]) and self.budget.allow(
                budget_action, status["mode"]
            )
        return self.budget.allow(budget_action, status["mode"])


guardian = GuardianEngine()
