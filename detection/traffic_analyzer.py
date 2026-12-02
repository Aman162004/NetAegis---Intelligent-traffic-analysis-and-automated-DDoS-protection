"""Integrated traffic analysis pipeline connecting capture, feature extraction, detectors, and classification."""

from __future__ import annotations

import time
from typing import Any
from datetime import datetime, timezone

from detection.anomaly_detector import StatisticalAnomalyDetector
from detection.feature_extractor import FeatureExtractor
from detection.icmp_detector import IcmpFloodDetector
from detection.models import DetectorResult, PacketMetadata, ThreatEvent, TrafficFeatures
from detection.packet_sniffer import PacketSniffer
from detection.risk_scorer import RiskScorer
from detection.syn_detector import SynFloodDetector
from detection.threat_classifier import ThreatClassifier
from detection.udp_detector import UdpFloodDetector
from detection.volumetric_detector import VolumetricFloodDetector


class TrafficAnalyzer:
    """Runs packet ingestion, rolling feature extraction, multi-vector detection, and risk scoring."""

    def __init__(self, thresholds: dict[str, Any] | None = None, window_seconds: int = 10) -> None:
        cfg = thresholds or {}
        det_cfg = cfg.get("detection", {})
        risk_cfg = cfg.get("risk_scoring", {})

        self.window_seconds = int(det_cfg.get("window_seconds", window_seconds))
        self.feature_extractor = FeatureExtractor(window_seconds=self.window_seconds)
        self.syn_detector = SynFloodDetector(det_cfg.get("syn_flood"))
        self.udp_detector = UdpFloodDetector(det_cfg.get("udp_flood"))
        self.icmp_detector = IcmpFloodDetector(det_cfg.get("icmp_flood"))
        self.volumetric_detector = VolumetricFloodDetector(det_cfg.get("volumetric"))
        self.anomaly_detector = StatisticalAnomalyDetector(det_cfg.get("ewma"))
        self.risk_scorer = RiskScorer(risk_cfg)
        self.threat_classifier = ThreatClassifier(
            risk_scorer=self.risk_scorer,
            dedup_window_seconds=int(risk_cfg.get("dedup_window_seconds", 15)),
        )

        self.last_features: TrafficFeatures | None = None
        self.last_event: ThreatEvent | None = None
        self.last_detectors: list[DetectorResult] = []
        self.last_latency_ms: float = 0.0

    def ingest_from_sniffer(self, sniffer: PacketSniffer, max_items: int = 1000) -> int:
        packets = sniffer.drain_packets(max_items=max_items)
        if packets:
            self.feature_extractor.add_packets(packets)
        return len(packets)

    def ingest_packets(self, packets: list[PacketMetadata]) -> None:
        self.feature_extractor.add_packets(packets)

    def analyze_features(
        self,
        features: TrafficFeatures,
        update_baseline: bool = True,
        *,
        observation_time: float | None = None,
    ) -> tuple[TrafficFeatures, ThreatEvent, list[DetectorResult]]:
        """Run all detectors, classify threat, and safely update EWMA baseline on non-attack windows."""
        start = time.perf_counter()

        syn_res = self.syn_detector.detect(
            features, baseline_pps=self.anomaly_detector.mean_pps
        )
        udp_res = self.udp_detector.detect(features)
        icmp_res = self.icmp_detector.detect(features)
        vol_res = self.volumetric_detector.detect(
            features,
            baseline_pps=self.anomaly_detector.mean_pps,
            baseline_bps=self.anomaly_detector.mean_bps,
        )
        # First pass anomaly check without mutating baseline until attack status is known
        anom_res = self.anomaly_detector.evaluate(
            features, confirmed_attack=False, update_baseline=False
        )

        detectors = [syn_res, udp_res, icmp_res, vol_res, anom_res]
        if observation_time is not None:
            features.timestamp = datetime.fromtimestamp(observation_time, timezone.utc).isoformat()
        threat_event = self.threat_classifier.classify(features, detectors, now_ts=observation_time)

        is_confirmed_attack = threat_event.status == "CONFIRMED_ATTACK" or any(
            r.triggered and r.score >= 70.0 for r in (syn_res, udp_res, icmp_res, vol_res)
        )
        if update_baseline:
            self.anomaly_detector.evaluate(
                features,
                confirmed_attack=is_confirmed_attack,
                update_baseline=True,
            )

        self.last_features = features
        self.last_event = threat_event
        self.last_detectors = detectors
        self.last_latency_ms = round((time.perf_counter() - start) * 1000.0, 3)

        return features, threat_event, detectors

    def analyze_current_window(
        self, reference_time: float | None = None, update_baseline: bool = True
    ) -> tuple[TrafficFeatures, ThreatEvent, list[DetectorResult]]:
        features = self.feature_extractor.extract(reference_time=reference_time)
        return self.analyze_features(features, update_baseline=update_baseline)
