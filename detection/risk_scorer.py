"""Configurable risk scoring engine separated from detection confidence."""

from __future__ import annotations

from typing import Any

from detection.models import DetectorResult


class RiskScorer:
    """Computes a 0-100 operational risk score and risk level from detector scores."""

    def __init__(self, config: dict[str, Any] | None = None) -> None:
        cfg = config or {}
        default_weights = {
            "syn": 0.25,
            "udp": 0.20,
            "icmp": 0.15,
            "volumetric": 0.20,
            "anomaly": 0.20,
        }
        weights = dict(cfg.get("weights", default_weights))
        total = sum(float(v) for v in weights.values())
        if total <= 0:
            raise ValueError("Risk scoring weights must be positive")
        self.weights = {k: float(v) / total for k, v in weights.items()}

        levels = cfg.get("levels", {})
        self.low_max = float(levels.get("low_max", 24))
        self.moderate_max = float(levels.get("moderate_max", 49))
        self.high_max = float(levels.get("high_max", 74))

    def risk_level_for(self, risk_score: float) -> str:
        if risk_score <= self.low_max:
            return "LOW"
        if risk_score <= self.moderate_max:
            return "MODERATE"
        if risk_score <= self.high_max:
            return "HIGH"
        return "CRITICAL"

    def score(self, detector_results: list[DetectorResult]) -> tuple[float, str, dict[str, float]]:
        """Return (risk_score, risk_level, detector_contributions)."""
        by_key: dict[str, float] = {}
        for result in detector_results:
            short = result.detector.replace("_detector", "")
            by_key[short] = float(result.score)

        weighted_sum = sum(
            by_key.get(key, 0.0) * weight for key, weight in self.weights.items()
        )
        max_detector = max(by_key.values(), default=0.0)
        # Blend weighted composite with strongest active vector so single-vector floods still score accurately
        combined = min(max(0.55 * weighted_sum + 0.45 * max_detector, 0.0), 100.0)
        risk_score = round(combined, 2)
        level = self.risk_level_for(risk_score)
        contributions = {
            key: round(by_key.get(key, 0.0) * weight, 2)
            for key, weight in self.weights.items()
        }
        return risk_score, level, contributions
