"""Aggregate volumetric and distributed-source flood detector."""

from __future__ import annotations

from typing import Any

from detection.models import DetectorResult, TrafficFeatures


class VolumetricFloodDetector:
    """Evaluates aggregate traffic volume and distributed source behavior across all IPs."""

    def __init__(self, config: dict[str, Any] | None = None) -> None:
        cfg = config or {}
        self.pps_threshold = float(cfg.get("pps_threshold", 120.0))
        self.bps_threshold = float(cfg.get("bps_threshold", 120000.0))
        self.spike_multiplier = float(cfg.get("spike_multiplier", 2.5))
        self.min_distributed_sources = int(cfg.get("min_distributed_sources", 10))

    def detect(
        self,
        features: TrafficFeatures,
        baseline_pps: float | None = None,
        baseline_bps: float | None = None,
    ) -> DetectorResult:
        if features.total_packets == 0:
            return DetectorResult(
                detector="volumetric_detector",
                score=0.0,
                confidence=0.1,
                attack_type="VOLUMETRIC_FLOOD_SUSPECTED",
                triggered=False,
                reasons=[],
                details={"pps": 0.0, "bps": 0.0},
            )

        pps_factor = min(features.pps / max(self.pps_threshold, 1.0), 1.0)
        bps_factor = min(features.bps / max(self.bps_threshold, 1.0), 1.0)

        spike_factor = 0.0
        if baseline_pps and baseline_pps > 1.0:
            spike_factor = min((features.pps / baseline_pps) / self.spike_multiplier, 1.0)
        elif baseline_bps and baseline_bps > 100.0:
            spike_factor = min((features.bps / baseline_bps) / self.spike_multiplier, 1.0)

        distributed_factor = 0.0
        is_distributed = (
            features.unique_src_ips >= self.min_distributed_sources
            and features.top_source_share < 0.35
            and features.pps >= self.pps_threshold * 0.5
        )
        if is_distributed:
            distributed_factor = min(features.unique_src_ips / (self.min_distributed_sources * 2), 1.0)

        proto_skew = max(features.tcp_ratio, features.udp_ratio, features.icmp_ratio)
        skew_factor = min(max(proto_skew - 0.5, 0.0) / 0.45, 1.0)

        score = round(
            min(
                (
                    0.35 * pps_factor
                    + 0.25 * bps_factor
                    + 0.15 * spike_factor
                    + 0.15 * distributed_factor
                    + 0.10 * skew_factor
                )
                * 100.0,
                100.0,
            ),
            2,
        )

        reasons: list[str] = []
        if features.pps >= self.pps_threshold:
            reasons.append(f"Aggregate PPS ({features.pps:.1f}) exceeded threshold ({self.pps_threshold:.1f})")
        if features.bps >= self.bps_threshold:
            reasons.append(f"Aggregate bandwidth ({features.bps:.1f} B/s) exceeded threshold")
        if is_distributed:
            reasons.append(
                f"Distributed traffic pattern ({features.unique_src_ips} sources, top share {features.top_source_share:.0%})"
            )
        if spike_factor >= 0.9:
            reasons.append("Sudden volumetric spike relative to baseline")

        attack_type = (
            "DISTRIBUTED_VOLUMETRIC_FLOOD_SUSPECTED"
            if is_distributed
            else "VOLUMETRIC_FLOOD_SUSPECTED"
        )
        triggered = score >= 45.0 or (
            features.pps >= self.pps_threshold and (is_distributed or features.bps >= self.bps_threshold)
        )
        confidence = round(
            min(
                0.2
                + (0.30 if features.pps >= self.pps_threshold else 0.0)
                + (0.20 if features.bps >= self.bps_threshold else 0.0)
                + (0.20 if is_distributed else 0.0)
                + (0.10 if spike_factor >= 0.8 else 0.0),
                0.95,
            ),
            3,
        )

        return DetectorResult(
            detector="volumetric_detector",
            score=score,
            confidence=confidence,
            attack_type=attack_type,
            triggered=triggered,
            reasons=reasons,
            details={
                "pps": features.pps,
                "bps": features.bps,
                "unique_sources": features.unique_src_ips,
                "top_source_share": features.top_source_share,
                "distributed": is_distributed,
            },
        )
