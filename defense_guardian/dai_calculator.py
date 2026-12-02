"""6-component Defense Amplification Index (DAI) calculator for NetAegis."""

from __future__ import annotations

import math
from typing import Any


DEFAULT_DAI_WEIGHTS: dict[str, float] = {
    "alert_pressure": 0.20,
    "queue_pressure": 0.20,
    "firewall_pressure": 0.20,
    "evidence_pressure": 0.15,
    "cpu_pressure": 0.15,
    "memory_pressure": 0.10,
}


def clamp01(value: float) -> float:
    """Normalize/clamp any finite float to [0.0, 1.0]."""
    if math.isnan(value) or math.isinf(value):
        raise ValueError("Measurement cannot be NaN or infinite")
    return round(min(max(float(value), 0.0), 1.0), 4)


def normalize_ratio(measured: float, budget: float) -> float:
    """Normalize a non-negative measurement against a positive budget into [0, 1]."""
    if math.isnan(measured) or math.isinf(measured) or measured < 0:
        raise ValueError(f"Measured value must be non-negative and finite, got {measured}")
    if budget <= 0 or math.isnan(budget) or math.isinf(budget):
        raise ValueError(f"Budget must be positive and finite, got {budget}")
    return clamp01(measured / budget)


class DAICalculator:
    """Computes the proposed 0-100 Defense Amplification Index from defensive workload metrics."""

    def __init__(
        self,
        weights: dict[str, float] | None = None,
        budgets: dict[str, float] | None = None,
    ) -> None:
        self.weights = dict(weights or DEFAULT_DAI_WEIGHTS)
        expected_keys = set(DEFAULT_DAI_WEIGHTS.keys())
        if set(self.weights.keys()) != expected_keys:
            raise ValueError(f"DAI weights must define keys: {sorted(expected_keys)}")
        self.weights = {key: float(value) for key, value in self.weights.items()}
        if any(not math.isfinite(value) or value < 0 for value in self.weights.values()):
            raise ValueError("DAI weights must be finite and non-negative")
        total = sum(self.weights.values())
        if abs(total - 1.0) > 1e-6:
            raise ValueError(f"DAI weights must sum to 1.0, got {total}")

        b = budgets or {}
        self.budgets = {
            "alert_rate_per_sec": float(b.get("alert_rate_per_sec", 10.0)),
            "max_alert_queue": float(b.get("max_alert_queue", 1000.0)),
            "firewall_actions_per_sec": float(b.get("firewall_actions_per_sec", 2.0)),
            "pcap_storage_mb": float(b.get("pcap_storage_mb", 500.0)),
            "cpu_percent": float(b.get("cpu_percent", 85.0)),
            "memory_percent": float(b.get("memory_percent", 85.0)),
        }

    def normalize_components(
        self,
        alert_rate: float = 0.0,
        queue_size: float = 0.0,
        firewall_rate: float = 0.0,
        evidence_storage_mb: float = 0.0,
        cpu_percent: float = 0.0,
        memory_percent: float = 0.0,
    ) -> dict[str, float]:
        """Convert raw operational measurements into clamped [0, 1] pressure components."""
        return {
            "alert_pressure": normalize_ratio(alert_rate, self.budgets["alert_rate_per_sec"]),
            "queue_pressure": normalize_ratio(queue_size, self.budgets["max_alert_queue"]),
            "firewall_pressure": normalize_ratio(
                firewall_rate, self.budgets["firewall_actions_per_sec"]
            ),
            "evidence_pressure": normalize_ratio(
                evidence_storage_mb, self.budgets["pcap_storage_mb"]
            ),
            "cpu_pressure": normalize_ratio(cpu_percent, self.budgets["cpu_percent"]),
            "memory_pressure": normalize_ratio(
                memory_percent, self.budgets["memory_percent"]
            ),
        }

    def calculate_from_components(self, components: dict[str, float]) -> float:
        """Calculate clamped [0, 100] DAI from pre-normalized [0, 1] components."""
        score = 0.0
        for name, weight in self.weights.items():
            val = float(components.get(name, 0.0))
            if not 0.0 <= val <= 1.0:
                raise ValueError(f"{name} must be between 0 and 1, got {val}")
            score += weight * val
        return round(min(max(score * 100.0, 0.0), 100.0), 2)

    def calculate(
        self,
        alert_rate: float = 0.0,
        queue_size: float = 0.0,
        firewall_rate: float = 0.0,
        evidence_storage_mb: float = 0.0,
        cpu_percent: float = 0.0,
        memory_percent: float = 0.0,
    ) -> dict[str, Any]:
        """Normalize operational measurements and return DAI score + normalized components."""
        components = self.normalize_components(
            alert_rate=alert_rate,
            queue_size=queue_size,
            firewall_rate=firewall_rate,
            evidence_storage_mb=evidence_storage_mb,
            cpu_percent=cpu_percent,
            memory_percent=memory_percent,
        )
        dai_score = self.calculate_from_components(components)
        return {
            "dai_score": dai_score,
            "components": components,
        }
