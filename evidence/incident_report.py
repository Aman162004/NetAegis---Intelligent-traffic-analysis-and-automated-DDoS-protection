"""JSON incident report generator with transparent metadata and non-compliance disclaimer."""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class IncidentReportGenerator:
    """Generates structured JSON forensic and operational reports for incidents."""

    def __init__(self, reports_dir: Path | str) -> None:
        self.reports_dir = Path(reports_dir)
        self.reports_dir.mkdir(parents=True, exist_ok=True)

    def generate(
        self,
        incident: dict[str, Any],
        mitigations: list[dict[str, Any]],
        guardian_history: list[dict[str, Any]],
        evidence: dict[str, Any] | None = None,
        save_to_disk: bool = True,
    ) -> dict[str, Any]:
        event_id = str(incident.get("event_id", incident.get("id", "unknown")))
        details = incident.get("details") or {}

        report = {
            "report_version": "1.0",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "disclaimer": (
                "NetAegis research prototype incident report. Automated report generation "
                "does not constitute regulatory compliance certification."
            ),
            "incident_summary": {
                "incident_id": event_id,
                "timestamp": incident.get("timestamp"),
                "started_at": incident.get("started_at") or incident.get("timestamp"),
                "ended_at": incident.get("ended_at"),
                "dai_at_detection": details.get("dai_at_detection"),
                "guardian_state": details.get("guardian_state"),
                "guardian_reason": details.get("guardian_reason"),
                "recovery": details.get("recovery"),
                "attack_type": incident.get("attack_type"),
                "status": incident.get("status"),
                "risk_score": incident.get("risk_score"),
                "confidence": incident.get("confidence"),
                "source_ip": incident.get("source_ip"),
                "protocol": incident.get("protocol"),
                "simulation_mode": bool(incident.get("simulation_mode", False)),
            },
            "detection_details": {
                "explanation": details.get("explanation", ""),
                "detector_contributions": details.get("detector_contributions", {}),
                "traffic_features": details.get("traffic_features", {}),
            },
            "attack_timeline": [
                {
                    "timestamp": incident.get("timestamp"),
                    "event": "INCIDENT_DETECTED",
                    "detail": details.get("explanation", incident.get("attack_type")),
                },
                *[
                    {
                        "timestamp": m.get("timestamp"),
                        "event": f"MITIGATION_{m.get('action')}",
                        "detail": f"target={m.get('target_ip')} mode={m.get('mode')} result={m.get('result')}",
                    }
                    for m in mitigations
                ],
            ],
            "mitigation_actions": mitigations,
            "guardian_state_changes": [
                {
                    "timestamp": g.get("timestamp"),
                    "guardian_state": g.get("guardian_state"),
                    "dai_score": g.get("dai_score"),
                }
                for g in guardian_history[-25:]
            ],
            "dai_history": [
                {
                    "timestamp": g.get("timestamp"),
                    "dai_score": g.get("dai_score"),
                    "cpu_usage": g.get("cpu_usage"),
                    "memory_usage": g.get("memory_usage"),
                }
                for g in guardian_history[-25:]
            ],
            "resource_consumption": (evidence or {}).get("resource_utilization", {}),
            "evidence_references": {
                "evidence_status": (evidence or {}).get("evidence_collection_status", "METADATA_ONLY"),
                "pcap": (evidence or {}).get("pcap"),
            },
        }

        if save_to_disk and re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", event_id):
            out_path = self.reports_dir / f"incident_{event_id}.json"
            with out_path.open("w", encoding="utf-8") as handle:
                json.dump(report, handle, indent=2, default=str)
            report["report_path"] = str(out_path)

        return report
