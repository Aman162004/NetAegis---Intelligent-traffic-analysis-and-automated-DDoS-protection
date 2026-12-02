"""Evidence collector with Guardian-aware sampling and deduplication."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from detection.models import ThreatEvent, TrafficFeatures
from evidence.pcap_manager import PcapManager


class EvidenceCollector:
    """Captures structured incident evidence while adapting sampling under Guardian pressure."""

    def __init__(self, pcap_manager: PcapManager) -> None:
        self.pcap_manager = pcap_manager
        self._records: dict[str, dict[str, Any]] = {}
        self._sample_counter = 0

    def collect(
        self,
        threat: ThreatEvent,
        features: TrafficFeatures,
        guardian_status: dict[str, Any],
        mitigation_record: dict[str, Any],
        capture_allowed: bool = True,
        interface: str = "auto",
    ) -> dict[str, Any]:
        g_state = str(guardian_status.get("guardian_state", "NORMAL"))
        policy = guardian_status.get("policy", {})
        sampling_rate = float(policy.get("evidence_sampling_rate", 1.0))

        self._sample_counter += 1
        always_capture = threat.risk_score >= 75.0 or threat.status == "CONFIRMED_ATTACK"

        if not always_capture and sampling_rate < 1.0:
            # Deterministic modulo sampling avoids random gaps in tests
            step = max(1, round(1.0 / max(sampling_rate, 0.1)))
            if self._sample_counter % step != 0:
                record = {
                    "incident_id": threat.event_id,
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "attack_classification": threat.attack_type,
                    "risk_score": threat.risk_score,
                    "guardian_state": g_state,
                    "dai_at_detection": guardian_status.get(
                        "dai_score", guardian_status.get("defense_amplification_index", 0.0)
                    ),
                    "mitigation_action": mitigation_record.get("action"),
                    "mitigation_result": mitigation_record.get("result"),
                    "evidence_collection_status": "SAMPLED_SKIPPED",
                    "pcap": {"status": "SKIPPED_SAMPLING", "file": None},
                }
                self._remember(threat.event_id, record)
                return record

        if threat.simulation_mode:
            pcap_info = {"status": "SIMULATION_METADATA_ONLY", "file": None}
        elif not capture_allowed:
            pcap_info = {"status": "SUPPRESSED_BY_POLICY", "file": None}
        else:
            pcap_info = self.pcap_manager.request_capture(
                incident_id=threat.event_id,
                guardian_state=g_state,
                source_ip=threat.source_ip,
                interface=interface,
            )

        record = {
            "incident_id": threat.event_id,
            "detection_timestamp": threat.timestamp,
            "collected_at": datetime.now(timezone.utc).isoformat(),
            "attack_classification": threat.attack_type,
            "risk_score": threat.risk_score,
            "risk_level": threat.risk_level,
            "confidence": threat.confidence,
            "traffic_statistics": {
                "pps": features.pps,
                "bps": features.bps,
                "total_packets": features.total_packets,
                "tcp_count": features.tcp_count,
                "udp_count": features.udp_count,
                "icmp_count": features.icmp_count,
                "unique_src_ips": features.unique_src_ips,
                "source_entropy": features.source_entropy,
            },
            "guardian_state": g_state,
            "dai_at_detection": guardian_status.get(
                "dai_score", guardian_status.get("defense_amplification_index", 0.0)
            ),
            "mitigation_action": mitigation_record.get("action"),
            "mitigation_result": mitigation_record.get("result"),
            "resource_utilization": guardian_status.get("resources", {}),
            "evidence_collection_status": "COLLECTED",
            "pcap": pcap_info,
            "simulation_mode": threat.simulation_mode,
        }
        self._remember(threat.event_id, record)
        return record

    def _remember(self, incident_id: str, record: dict[str, Any]) -> None:
        self._records.pop(incident_id, None)
        self._records[incident_id] = record
        if len(self._records) > 1024:
            self._records.pop(next(iter(self._records)))

    def get_evidence(self, incident_id: str) -> dict[str, Any] | None:
        return self._records.get(incident_id)
