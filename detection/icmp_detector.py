"""ICMP flood detector analyzing ICMP rate, traffic ratio, packet size, and source diversity."""

from __future__ import annotations

from typing import Any

from detection.models import DetectorResult, TrafficFeatures


class IcmpFloodDetector:
    """Detects ICMP floods and abnormal large-payload ICMP bursts."""

    def __init__(self, config: dict[str, Any] | None = None) -> None:
        cfg = config or {}
        self.pps_threshold = float(cfg.get("pps_threshold", 30.0))
        self.ratio_threshold = float(cfg.get("ratio_threshold", 0.45))
        self.large_packet_bytes = int(cfg.get("large_packet_bytes", 512))

    def detect(self, features: TrafficFeatures) -> DetectorResult:
        if features.icmp_count == 0:
            return DetectorResult(
                detector="icmp_detector",
                score=0.0,
                confidence=0.1,
                attack_type="ICMP_FLOOD_SUSPECTED",
                triggered=False,
                reasons=[],
                details={"icmp_pps": 0.0, "icmp_ratio": 0.0},
            )

        pps_factor = min(features.icmp_pps / max(self.pps_threshold * 1.5, 1.0), 1.0)
        ratio_factor = min(features.icmp_ratio / max(self.ratio_threshold, 0.1), 1.0)
        size_factor = min(features.icmp_avg_size / max(self.large_packet_bytes, 64), 1.0)
        diversity_factor = min(features.unique_src_ips / 20.0, 1.0)

        score = round(
            min(
                (0.40 * pps_factor + 0.30 * ratio_factor + 0.20 * size_factor + 0.10 * diversity_factor)
                * 100.0,
                100.0,
            ),
            2,
        )

        reasons: list[str] = []
        if features.icmp_pps >= self.pps_threshold:
            reasons.append(f"ICMP rate elevated ({features.icmp_pps:.1f} pps)")
        if features.icmp_ratio >= self.ratio_threshold:
            reasons.append(f"ICMP traffic share high ({features.icmp_ratio:.0%})")
        if features.icmp_avg_size >= self.large_packet_bytes:
            reasons.append(f"Large average ICMP packet size ({features.icmp_avg_size:.0f} bytes)")

        triggered = score >= 45.0 or (
            features.icmp_pps >= self.pps_threshold and features.icmp_ratio >= self.ratio_threshold
        )
        confidence = round(
            min(
                0.2
                + (0.35 if features.icmp_pps >= self.pps_threshold else 0.0)
                + (0.25 if features.icmp_ratio >= self.ratio_threshold else 0.0)
                + (0.15 if features.icmp_avg_size >= self.large_packet_bytes else 0.0),
                0.95,
            ),
            3,
        )

        return DetectorResult(
            detector="icmp_detector",
            score=score,
            confidence=confidence,
            attack_type="ICMP_FLOOD_SUSPECTED",
            triggered=triggered,
            reasons=reasons,
            details={
                "icmp_pps": features.icmp_pps,
                "icmp_ratio": features.icmp_ratio,
                "icmp_avg_size": features.icmp_avg_size,
                "unique_sources": features.unique_src_ips,
            },
        )
