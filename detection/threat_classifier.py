"""Multi-signal threat classifier with deduplication and attack duration tracking."""

from __future__ import annotations

import time
import uuid
from datetime import datetime, timezone
from typing import Any

from detection.models import DetectorResult, ThreatEvent, TrafficFeatures
from detection.risk_scorer import RiskScorer


class ThreatClassifier:
    """Combines detector signals and risk scores into deduplicated ThreatEvent records."""

    def __init__(
        self,
        risk_scorer: RiskScorer | None = None,
        dedup_window_seconds: int = 15,
    ) -> None:
        self.risk_scorer = risk_scorer or RiskScorer()
        self.dedup_window_seconds = dedup_window_seconds
        self._active_attacks: dict[str, dict[str, Any]] = {}

    def classify(
        self,
        features: TrafficFeatures,
        detector_results: list[DetectorResult],
        now_ts: float | None = None,
    ) -> ThreatEvent:
        now = now_ts if now_ts is not None else time.time()
        risk_score, risk_level, contributions = self.risk_scorer.score(detector_results)

        triggered = [r for r in detector_results if r.triggered]
        if triggered:
            primary = max(triggered, key=lambda r: (r.score * r.confidence, r.score))
        else:
            primary = max(detector_results, key=lambda r: r.score, default=None)

        if primary is None or (not triggered and risk_score < 25.0):
            attack_type = "NORMAL_TRAFFIC"
            confidence = 0.95 if features.total_packets > 0 else 1.0
            status = "NORMAL"
            explanation = "Traffic metrics remain within normal operating thresholds."
        else:
            attack_type = primary.attack_type
            # Confidence reflects detector agreement and signal clarity, independent of impact/risk score
            agreement_bonus = 0.08 * max(len(triggered) - 1, 0)
            confidence = round(min(primary.confidence + agreement_bonus, 0.99), 3)

            if len(triggered) >= 2 and risk_score >= 60.0 or risk_score >= 75.0:
                status = "CONFIRMED_ATTACK"
            elif triggered or risk_score >= 25.0:
                status = "SUSPICIOUS"
            else:
                status = "NORMAL"

            all_reasons = [reason for r in triggered for reason in r.reasons]
            if not all_reasons and primary.reasons:
                all_reasons = primary.reasons
            explanation = (
                "; ".join(all_reasons)
                if all_reasons
                else f"{primary.detector} elevated score={primary.score:.1f}"
            )

        distributed = (
            features.unique_src_ips >= 10 and features.top_source_share < 0.35
        )
        source_ip = None if distributed else features.top_source_ip
        protocol = self._dominant_protocol(features)

        dedup_key = f"{features.simulation_mode}:{attack_type}:{source_ip or 'DISTRIBUTED'}"
        deduplicated = False
        duration = 0.0
        if status != "NORMAL":
            existing = self._active_attacks.get(dedup_key)
            if existing and (now - existing["last_seen"]) <= self.dedup_window_seconds:
                duration = round(now - existing["first_seen"], 2)
                existing["last_seen"] = now
                deduplicated = True
                event_id = existing["event_id"]
            else:
                event_id = str(uuid.uuid4())
                self._active_attacks[dedup_key] = {
                    "event_id": event_id,
                    "first_seen": now,
                    "last_seen": now,
                }
        else:
            event_id = str(uuid.uuid4())
            self._prune_expired(now)

        return ThreatEvent(
            event_id=event_id,
            timestamp=datetime.fromtimestamp(now, timezone.utc).isoformat(),
            attack_type=attack_type,
            confidence=confidence,
            risk_score=risk_score,
            risk_level=risk_level,
            source_ip=source_ip,
            protocol=protocol,
            pps=features.pps,
            status=status,
            explanation=explanation,
            duration_seconds=duration,
            distributed_attack=distributed,
            unique_sources=features.unique_src_ips,
            detector_contributions=contributions,
            deduplicated=deduplicated,
            simulation_mode=features.simulation_mode,
        )

    def _prune_expired(self, now: float) -> None:
        expired = [
            key
            for key, info in self._active_attacks.items()
            if (now - info["last_seen"]) > self.dedup_window_seconds * 2
        ]
        for key in expired:
            self._active_attacks.pop(key, None)

    @staticmethod
    def _dominant_protocol(features: TrafficFeatures) -> str:
        counts = {
            "TCP": features.tcp_count,
            "UDP": features.udp_count,
            "ICMP": features.icmp_count,
        }
        top_proto, top_val = max(counts.items(), key=lambda kv: kv[1])
        return top_proto if top_val > 0 else "OTHER"
