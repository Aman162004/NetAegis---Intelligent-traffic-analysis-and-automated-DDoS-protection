"""UDP flood detector with conservative amplification classification."""

from __future__ import annotations

from typing import Any

from detection.models import DetectorResult, TrafficFeatures


class UdpFloodDetector:
    """Detects UDP flooding without falsely assuming amplification without evidence."""

    def __init__(self, config: dict[str, Any] | None = None) -> None:
        cfg = config or {}
        self.pps_threshold = float(cfg.get("pps_threshold", 60.0))
        self.bps_threshold = float(cfg.get("bps_threshold", 50000.0))
        self.ratio_threshold = float(cfg.get("ratio_threshold", 0.65))
        self.amplification_ports = set(
            cfg.get("amplification_ports", [53, 123, 161, 389, 1900, 11211])
        )

    def detect(self, features: TrafficFeatures) -> DetectorResult:
        if features.udp_count == 0:
            return DetectorResult(
                detector="udp_detector",
                score=0.0,
                confidence=0.1,
                attack_type="UDP_FLOOD_SUSPECTED",
                triggered=False,
                reasons=[],
                details={"udp_pps": 0.0, "udp_bps": 0.0},
            )

        pps_factor = min(features.udp_pps / max(self.pps_threshold * 1.5, 1.0), 1.0)
        bps_factor = min(features.udp_bps / max(self.bps_threshold * 1.5, 1.0), 1.0)
        ratio_factor = min(features.udp_ratio / max(self.ratio_threshold, 0.1), 1.0)
        conc_factor = features.dst_ip_concentration

        score = round(
            min(
                (0.35 * pps_factor + 0.25 * bps_factor + 0.25 * ratio_factor + 0.15 * conc_factor)
                * 100.0,
                100.0,
            ),
            2,
        )

        reasons: list[str] = []
        if features.udp_pps >= self.pps_threshold:
            reasons.append(f"UDP rate elevated ({features.udp_pps:.1f} pps)")
        if features.udp_bps >= self.bps_threshold:
            reasons.append(f"UDP bandwidth elevated ({features.udp_bps:.1f} B/s)")
        if features.udp_ratio >= self.ratio_threshold:
            reasons.append(f"UDP dominance ({features.udp_ratio:.0%} of traffic)")

        amp_port_hit = any(p in self.amplification_ports for p in features.top_src_ports)
        has_amplification_evidence = amp_port_hit and features.avg_packet_size >= 512
        attack_type = (
            "UDP_AMPLIFICATION_SUSPECTED"
            if has_amplification_evidence
            else "UDP_FLOOD_SUSPECTED"
        )
        if has_amplification_evidence:
            reasons.append("Large payloads from known UDP amplification source port")

        triggered = score >= 45.0 or (
            features.udp_pps >= self.pps_threshold and features.udp_ratio >= self.ratio_threshold
        )
        confidence = round(
            min(
                0.2
                + (0.30 if features.udp_pps >= self.pps_threshold else 0.0)
                + (0.20 if features.udp_bps >= self.bps_threshold else 0.0)
                + (0.20 if features.udp_ratio >= self.ratio_threshold else 0.0)
                + (0.10 if features.dst_ip_concentration >= 0.7 else 0.0),
                0.96,
            ),
            3,
        )

        return DetectorResult(
            detector="udp_detector",
            score=score,
            confidence=confidence,
            attack_type=attack_type,
            triggered=triggered,
            reasons=reasons,
            details={
                "udp_pps": features.udp_pps,
                "udp_bps": features.udp_bps,
                "udp_ratio": features.udp_ratio,
                "dst_concentration": features.dst_ip_concentration,
                "source_entropy": features.source_entropy,
                "amplification_evidence": has_amplification_evidence,
            },
        )
