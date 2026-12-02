"""TCP SYN flood detector analyzing SYN volume, SYN/ACK imbalance, and SYN-only ratios."""

from __future__ import annotations

from typing import Any

from detection.models import DetectorResult, TrafficFeatures


class SynFloodDetector:
    """Detects TCP SYN flood anomalies using multiple TCP behavioral indicators."""

    def __init__(self, config: dict[str, Any] | None = None) -> None:
        cfg = config or {}
        self.min_syn_packets = int(cfg.get("min_syn_packets", 40))
        self.syn_ack_ratio_threshold = float(cfg.get("syn_ack_ratio_threshold", 3.0))
        self.min_syn_only_ratio = float(cfg.get("min_syn_only_ratio", 0.65))
        self.pps_threshold = float(cfg.get("pps_threshold", 50.0))

    def detect(
        self, features: TrafficFeatures, baseline_pps: float | None = None
    ) -> DetectorResult:
        if features.tcp_count == 0 or features.syn_packets == 0:
            return DetectorResult(
                detector="syn_detector",
                score=0.0,
                confidence=0.1,
                attack_type="TCP_SYN_FLOOD_SUSPECTED",
                triggered=False,
                reasons=[],
                details={"syn_packets": 0, "syn_ack_ratio": 0.0},
            )

        syn_only_ratio = features.syn_only_attempts / max(features.syn_packets, 1)
        syn_pps = features.syn_packets / max(features.window_seconds, 1.0)
        eff_pps_thresh = (
            max(self.pps_threshold, baseline_pps * 2.5)
            if baseline_pps and baseline_pps > 0
            else self.pps_threshold
        )

        vol_score = min(features.syn_packets / max(self.min_syn_packets * 2, 1), 1.0)
        ratio_score = min(
            features.syn_ack_ratio / max(self.syn_ack_ratio_threshold * 2, 1.0), 1.0
        )
        syn_only_score = (
            min(syn_only_ratio / max(self.min_syn_only_ratio, 0.1), 1.0)
            if features.syn_packets >= 10
            else 0.0
        )
        pps_score = min(syn_pps / max(eff_pps_thresh, 1.0), 1.0)

        raw_score = (
            0.30 * vol_score
            + 0.30 * ratio_score
            + 0.25 * syn_only_score
            + 0.15 * pps_score
        ) * 100.0
        score = round(min(max(raw_score, 0.0), 100.0), 2)

        reasons: list[str] = []
        if features.syn_packets >= self.min_syn_packets:
            reasons.append(f"High SYN volume ({features.syn_packets} SYN packets in window)")
        if features.syn_ack_ratio >= self.syn_ack_ratio_threshold:
            reasons.append(f"SYN/ACK imbalance ({features.syn_ack_ratio:.2f}:1)")
        if syn_only_ratio >= self.min_syn_only_ratio and features.syn_packets >= 10:
            reasons.append(f"High SYN-only attempt share ({syn_only_ratio:.0%})")
        if syn_pps >= eff_pps_thresh:
            reasons.append(f"SYN rate ({syn_pps:.1f} pps) exceeded threshold ({eff_pps_thresh:.1f} pps)")

        triggered = score >= 45.0 or (
            features.syn_packets >= self.min_syn_packets
            and features.syn_ack_ratio >= self.syn_ack_ratio_threshold
        )
        confidence = round(
            min(
                0.2
                + (0.25 if features.syn_packets >= self.min_syn_packets else 0.0)
                + (0.25 if features.syn_ack_ratio >= self.syn_ack_ratio_threshold else 0.0)
                + (0.20 if syn_only_ratio >= self.min_syn_only_ratio else 0.0)
                + (0.10 if features.unique_src_ips >= 5 else 0.0),
                0.98,
            ),
            3,
        )

        return DetectorResult(
            detector="syn_detector",
            score=score,
            confidence=confidence,
            attack_type="TCP_SYN_FLOOD_SUSPECTED",
            triggered=triggered,
            reasons=reasons,
            details={
                "syn_packets": features.syn_packets,
                "ack_packets": features.ack_packets,
                "syn_ack_ratio": features.syn_ack_ratio,
                "syn_only_ratio": round(syn_only_ratio, 3),
                "syn_pps": round(syn_pps, 2),
                "unique_sources": features.unique_src_ips,
            },
        )
