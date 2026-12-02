"""EWMA statistical anomaly detector that excludes confirmed attack windows from baseline updates."""

from __future__ import annotations

import math
from typing import Any

from detection.models import DetectorResult, TrafficFeatures


class StatisticalAnomalyDetector:
    """Maintains an EWMA mean/variance baseline over traffic PPS with warm-up gating."""

    def __init__(self, config: dict[str, Any] | None = None) -> None:
        cfg = config or {}
        self.alpha = float(cfg.get("alpha", 0.2))
        if not 0.0 < self.alpha <= 1.0:
            raise ValueError("EWMA alpha must be in (0, 1]")
        self.warmup_windows = int(cfg.get("warmup_windows", 10))
        self.z_score_threshold = float(cfg.get("z_score_threshold", 3.0))
        self.min_std_dev = float(cfg.get("min_std_dev", 5.0))

        self.windows_observed = 0
        self.mean_pps: float | None = None
        self.variance_pps: float = 0.0
        self.mean_bps: float | None = None

    @property
    def std_dev(self) -> float:
        return max(math.sqrt(max(self.variance_pps, 0.0)), self.min_std_dev)

    @property
    def is_warmed_up(self) -> bool:
        return self.windows_observed >= self.warmup_windows and self.mean_pps is not None

    @property
    def dynamic_threshold(self) -> float:
        if self.mean_pps is None:
            return 0.0
        return round(self.mean_pps + self.z_score_threshold * self.std_dev, 3)

    def evaluate(
        self,
        features: TrafficFeatures,
        confirmed_attack: bool = False,
        update_baseline: bool = True,
    ) -> DetectorResult:
        """Evaluate current window against EWMA baseline and selectively update baseline."""
        current_pps = features.pps

        if self.mean_pps is None:
            if update_baseline and not confirmed_attack:
                self.mean_pps = current_pps
                self.mean_bps = features.bps
                self.variance_pps = 0.0
                self.windows_observed = 1
            return DetectorResult(
                detector="anomaly_detector",
                score=0.0,
                confidence=0.1,
                attack_type="STATISTICAL_TRAFFIC_ANOMALY",
                triggered=False,
                reasons=[],
                details={
                    "warmed_up": False,
                    "windows_observed": self.windows_observed,
                    "baseline_mean_pps": self.mean_pps or 0.0,
                    "std_dev": self.std_dev,
                    "dynamic_threshold": self.dynamic_threshold,
                    "current_pps": current_pps,
                },
            )

        diff = current_pps - self.mean_pps
        z_score = diff / self.std_dev if self.std_dev > 0 else 0.0
        threshold = self.dynamic_threshold

        if not self.is_warmed_up:
            score = 0.0
            triggered = False
            confidence = 0.15
            reasons = []
        else:
            ratio = max(z_score / max(self.z_score_threshold * 1.5, 1.0), 0.0)
            score = round(min(ratio * 100.0, 100.0), 2)
            triggered = z_score >= self.z_score_threshold and current_pps > threshold
            confidence = round(min(0.25 + max(z_score - 1.0, 0.0) * 0.15, 0.94), 3)
            reasons = (
                [
                    f"EWMA PPS ({current_pps:.1f}) exceeded dynamic threshold ({threshold:.1f}, z={z_score:.2f})"
                ]
                if triggered
                else []
            )

        # Never pollute the EWMA baseline with confirmed attack traffic
        if update_baseline and not confirmed_attack:
            self.mean_pps = (1.0 - self.alpha) * self.mean_pps + self.alpha * current_pps
            self.variance_pps = (1.0 - self.alpha) * self.variance_pps + self.alpha * (diff ** 2)
            if self.mean_bps is None:
                self.mean_bps = features.bps
            else:
                self.mean_bps = (1.0 - self.alpha) * self.mean_bps + self.alpha * features.bps
            self.windows_observed += 1

        return DetectorResult(
            detector="anomaly_detector",
            score=score,
            confidence=confidence,
            attack_type="STATISTICAL_TRAFFIC_ANOMALY",
            triggered=triggered,
            reasons=reasons,
            details={
                "warmed_up": self.is_warmed_up,
                "windows_observed": self.windows_observed,
                "baseline_mean_pps": round(self.mean_pps, 3),
                "baseline_mean_bps": round(self.mean_bps or 0.0, 2),
                "std_dev": round(self.std_dev, 3),
                "dynamic_threshold": threshold,
                "z_score": round(z_score, 3),
                "current_pps": current_pps,
            },
        )
