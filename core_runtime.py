"""Core integrated NetAegis runtime pipeline coordinating all 15 engines."""

from __future__ import annotations

import asyncio
import time
from datetime import datetime, timedelta, timezone
from typing import Any
from collections.abc import Callable

from storage.database import utc_now_iso

from analytics.attack_statistics import AttackStatistics
from analytics.performance_metrics import PerformanceMetrics
from analytics.protocol_analytics import ProtocolAnalytics
from analytics.traffic_analytics import TrafficAnalytics
from config.logging_config import configure_logging, get_logger
from config.settings import Settings, get_settings
from dashboard.websocket_manager import WebSocketManager
from defense_guardian.guardian_engine import GuardianEngine
from defense_guardian.resource_monitor import get_resource_metrics
from detection.models import PacketMetadata, ThreatEvent, TrafficFeatures
from detection.packet_sniffer import PacketSniffer
from detection.traffic_analyzer import TrafficAnalyzer
from evidence.evidence_collector import EvidenceCollector
from evidence.incident_report import IncidentReportGenerator
from evidence.pcap_manager import PcapManager
from mitigation.mitigation_engine import MitigationEngine
from ml.inference_engine import MLInferenceEngine
from ml.model_loader import ModelLoader
from storage.database import DatabaseManager
from storage.event_repository import EventRepository
from storage.guardian_repository import GuardianRepository
from storage.traffic_repository import TrafficRepository

logger = get_logger("runtime")


class NetAegisRuntime:
    """Wires PacketSniffer, Detection, Guardian, Mitigation, Evidence, SQLite, Analytics, ML, and WS."""

    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings or get_settings()
        configure_logging(self.settings.log_level, self.settings.logs_dir)

        self.db = DatabaseManager(self.settings.database_path)
        self.event_repo = EventRepository(self.db)
        self.traffic_repo = TrafficRepository(self.db)
        self.guardian_repo = GuardianRepository(self.db)

        self.sniffer = PacketSniffer(
            interface=self.settings.network_interface,
            max_queue_size=int(
                self.settings.thresholds.get("detection", {}).get("max_packet_queue", 5000)
            ),
            simulation_fallback=self.settings.simulation_enabled and not self.settings.packet_capture_enabled,
        )
        self.analyzer = TrafficAnalyzer(
            thresholds=self.settings.thresholds,
            window_seconds=self.settings.detection_window_seconds,
        )
        self.guardian = GuardianEngine(
            window_seconds=self.settings.guardian_window_seconds,
            max_events=self.settings.max_guardian_events,
            config=self.settings.thresholds.get("guardian"),
            pcap_dir=str(self.settings.pcap_dir),
        )
        self.mitigation = MitigationEngine(
            firewall_mode=self.settings.firewall_mode,
            firewall_backend=self.settings.firewall_backend,
            firewall_rules=self.settings.firewall_rules,
            management_ips=self.settings.management_ips,
        )
        self.pcap_manager = PcapManager(
            pcap_dir=self.settings.pcap_dir,
            enabled=self.settings.pcap_enabled,
            max_storage_mb=self.settings.max_pcap_storage_mb,
            retention_files=self.settings.pcap_retention_files,
            max_concurrent=int(
                self.settings.thresholds.get("guardian", {})
                .get("budgets", {})
                .get("max_concurrent_pcap", 1)
            ),
        )
        self.evidence_collector = EvidenceCollector(self.pcap_manager)
        self.report_generator = IncidentReportGenerator(self.settings.reports_dir)

        self.traffic_analytics = TrafficAnalytics(self.traffic_repo)
        self.attack_stats = AttackStatistics(self.db)
        self.protocol_analytics = ProtocolAnalytics(self.db)
        self.performance_metrics = PerformanceMetrics(self.db, self.guardian_repo)

        self.model_loader = ModelLoader(
            model_path=self.settings.ml_model_path,
            enabled=self.settings.ml_enabled,
        )
        self.ml_engine = MLInferenceEngine(self.model_loader)
        self.ws_manager = WebSocketManager()

        self._runtime_lock = asyncio.Lock()
        self._simulation_control_lock = asyncio.Lock()
        self._shutdown = asyncio.Event()
        self._processed_packets = 0
        self._last_ingest_time: float | None = None
        self.host_resources: dict[str, Any] = {}
        self._next_maintenance = 0.0
        self._next_retention = 0.0
        self._last_tick: str | None = None
        self._last_monitor_error: str | None = None
        self._running_loop_task: asyncio.Task[Any] | None = None
        self._simulation_task: asyncio.Task[Any] | None = None
        self._simulation_status: dict[str, Any] = {
            "active": False,
            "paused": False,
            "scenario": None,
            "steps_completed": 0,
            "steps_total": 0,
            "summary": None,
        }
        self._last_experiment_summary: dict[str, Any] | None = None
        self._latest_snapshot: dict[str, Any] = {}
        self._previous_guardian_state: str = "NORMAL"
        self._topology_nodes: dict[str, dict[str, Any]] = {}
        self._last_mitigation_latency_ms: float = 0.0

    def process_packets(
        self,
        packets: list[PacketMetadata],
        synthetic_resources: dict[str, float] | None = None,
        synthetic_workload: dict[str, float] | None = None,
        reference_time: float | None = None,
        persist: bool = True,
        *,
        input_mode: str | None = None,
        fixed_window: bool = False,
    ) -> dict[str, Any]:
        """Execute one full end-to-end detection -> guardian -> mitigation -> evidence -> storage cycle."""
        if input_mode in {"offline_pcap", "randomized_synthetic"} and self.mitigation.firewall.mode != "dry_run":
            raise ValueError("Offline observations require dry-run mitigation")
        t0 = time.perf_counter()
        elapsed = t0 - self._last_ingest_time if self._last_ingest_time is not None else 1.0
        self._last_ingest_time = t0
        self._processed_packets += len(packets)
        if fixed_window:
            features = self.analyzer.feature_extractor.extract_from_packets(packets)
            features, threat, detectors = self.analyzer.analyze_features(
                features, observation_time=reference_time
            )
        else:
            if packets:
                self.analyzer.ingest_packets(packets)
            features, threat, detectors = self.analyzer.analyze_current_window(
                reference_time=reference_time
            )
        if input_mode is None:
            input_mode = (
                "synthetic_demo" if threat.simulation_mode or synthetic_resources is not None
                or synthetic_workload is not None
                else "live_capture" if self.sniffer.mode == "live" else "unattributed"
            )

        observation_elapsed = features.window_seconds if fixed_window else elapsed
        # Report alert event to Guardian when threat is suspicious or confirmed
        if threat.status != "NORMAL":
            self.guardian.record_event(
                "alert",
                source_ip=threat.source_ip,
                duplicate=threat.deduplicated,
                latency_ms=self.analyzer.last_latency_ms,
            )

        previous_state = self.guardian.guardian_state
        guardian_status = self.guardian.evaluate_workload(
            queue_size=self.sniffer.packet_queue.qsize(),
            evidence_storage_mb=self.pcap_manager.storage_usage_mb(),
            processing_latency_ms=self.analyzer.last_latency_ms,
            synthetic_resources=synthetic_resources,
            synthetic_workload=synthetic_workload,
            adapt=self.settings.guardian_enabled,
        )

        t_mit0 = time.perf_counter()
        mitigation_record = self.mitigation.evaluate_and_mitigate(
            threat, guardian_status,
            allow_block=lambda: guardian_status["defense_budget"]["allow_auto_ban"]
            and self.guardian.budget.allow("firewall", guardian_status["guardian_state"]),
        )
        mit_latency_ms = round((time.perf_counter() - t_mit0) * 1000.0, 3)
        self._last_mitigation_latency_ms = mit_latency_ms

        if (mitigation_record["action"] in {"TEMPORARY_BLOCK", "EXTEND_BLOCK"}
                and mitigation_record["mode"] == "live" and mitigation_record["result"] == "SUCCESS"):
            self.guardian.record_event("firewall_change", source_ip=threat.source_ip)

        evidence_record = self.evidence_collector.collect(
            threat=threat,
            features=features,
            guardian_status=guardian_status,
            mitigation_record=mitigation_record,
            capture_allowed=bool(
                self.sniffer.mode == "live" and self.settings.pcap_enabled
                and threat.source_ip
                and guardian_status["defense_budget"]["allow_pcap_capture"]
                and self.guardian.budget.allow("pcap", guardian_status["mode"])
            ),
            interface=self.settings.network_interface,
        ) if threat.status != "NORMAL" else {}
        if evidence_record.get("pcap", {}).get("status") == "CAPTURE_STARTED":
            self.guardian.record_event("pcap_job", source_ip=threat.source_ip)

        ml_prediction = self.ml_engine.predict(features)
        total_latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        self.performance_metrics.record_latencies(
            detection_ms=self.analyzer.last_latency_ms,
            mitigation_ms=mit_latency_ms,
        )

        self._update_topology(
            packets=packets,
            threat=threat,
            guardian_status=guardian_status,
            mitigation_record=mitigation_record,
            elapsed=observation_elapsed,
            input_mode=input_mode,
        )

        self.host_resources = (
            get_resource_metrics(pcap_dir=self.settings.pcap_dir)
            if guardian_status["resources"]["synthetic"] else guardian_status["resources"]
        )
        timeline = {
            "normal_pps": features.pps if threat.status == "NORMAL" else 0.0,
            "syn_count": features.syn_only_attempts,
            "anomaly_count": int(detectors[-1].triggered),
            "mitigation_count": int(mitigation_record["action"] != "MONITOR"),
            "detection_latency_ms": self.analyzer.last_latency_ms,
            "mitigation_latency_ms": mit_latency_ms,
        }
        if persist:
            self._persist_cycle(
                features=features,
                threat=threat,
                guardian_status=guardian_status,
                mitigation_record=mitigation_record,
                total_latency_ms=total_latency_ms,
                evidence_record=evidence_record,
                timeline=timeline,
            )

        snapshot = {
            "timestamp": threat.timestamp,
            "input_mode": input_mode,
            "simulation_mode": threat.simulation_mode or guardian_status.get("simulation_mode", False),
            "traffic": {
                **features.model_dump(), **timeline, "processed_packets": self._processed_packets,
                "bits_per_second": features.bps * 8,
                "ingest_pps": round(len(packets) / max(observation_elapsed, 0.01), 2),
            },
            "threat": threat.model_dump(),
            "detectors": [d.model_dump() for d in detectors],
            "guardian": guardian_status,
            "host_resources": self.host_resources,
            "mitigation": mitigation_record,
            "evidence": evidence_record,
            "ml": ml_prediction,
            "topology": self.get_topology(),
            "detection_latency_ms": self.analyzer.last_latency_ms,
            "mitigation_latency_ms": mit_latency_ms,
            "processing_latency_ms": total_latency_ms,
            "previous_guardian_state": previous_state,
        }
        self._latest_snapshot = snapshot
        return snapshot

    def _update_topology(
        self,
        packets: list[PacketMetadata],
        threat: ThreatEvent,
        guardian_status: dict[str, Any],
        mitigation_record: dict[str, Any],
        elapsed: float,
        input_mode: str,
    ) -> None:
        now_ts = time.time()
        blocked_ips = {b["ip"] for b in self.mitigation.blocklist.list_active()}
        rate_limited_ips = {r["ip"] for r in self.mitigation.rate_limiter.list_active()}
        g_state = str(guardian_status.get("guardian_state", "NORMAL"))

        source_counts: dict[str, dict[str, Any]] = {}
        for pkt in packets:
            entry = source_counts.setdefault(
                pkt.src_ip,
                {"packet_count": 0, "protocol": pkt.protocol, "simulation_mode": pkt.simulation_mode},
            )
            entry["packet_count"] += 1
            entry["protocol"] = pkt.protocol

        batch_time = max(elapsed, 0.01)
        for src_ip, info in list(source_counts.items())[:24]:
            matches = threat.status != "NORMAL" and (threat.source_ip == src_ip or threat.distributed_attack)
            if src_ip in blocked_ips:
                node_status = "SUSPICIOUS"
            elif (
                src_ip in rate_limited_ips
                or matches
            ):
                node_status = "SUSPICIOUS"
            elif src_ip in self.mitigation.validator.allowlist_ips:
                node_status = "AUTHORIZED"
            else:
                node_status = "NORMAL"

            self._topology_nodes[src_ip] = {
                "id": src_ip,
                "ip": src_ip,
                "role": "source",
                "status": node_status,
                "protocol": info["protocol"],
                "packet_count": info["packet_count"],
                "pps": round(info["packet_count"] / batch_time, 2),
                "classification": threat.attack_type if matches else None,
                "risk_score": threat.risk_score if matches else None,
                "guardian_decision": g_state,
                "mitigation_status": (
                    "DRY_RUN_BLOCK" if src_ip in blocked_ips and self.mitigation.firewall.mode == "dry_run" else "RULE_INSTALLED"
                    if src_ip in blocked_ips
                    else ("RATE_POLICY_TRACKED" if src_ip in rate_limited_ips else mitigation_record.get("action", "MONITOR") if matches else "MONITOR")
                ),
                "simulation_mode": info["simulation_mode"],
                "input_mode": input_mode,
                "last_seen": now_ts,
            }

        # Keep topology bounded to 24 most recent nodes
        if len(self._topology_nodes) > 24:
            ordered = sorted(
                self._topology_nodes.items(),
                key=lambda kv: kv[1]["last_seen"],
                reverse=True,
            )[:24]
            self._topology_nodes = dict(ordered)

    def get_topology(self) -> dict[str, Any]:
        blocked_ips = {b["ip"] for b in self.mitigation.blocklist.list_active()}
        rate_limited_ips = {r["ip"] for r in self.mitigation.rate_limiter.list_active()}
        nodes = []
        edges = []
        for node in tuple(self._topology_nodes.values()):
            if time.time() - node["last_seen"] > 60:
                continue
            updated = dict(node)
            if updated["mitigation_status"] in {"DRY_RUN_BLOCK", "RULE_INSTALLED"} and updated["ip"] not in blocked_ips:
                updated.update(status="NORMAL", mitigation_status="MONITOR")
            if updated["ip"] in blocked_ips:
                updated["status"] = "SUSPICIOUS"
                updated["mitigation_status"] = "DRY_RUN_BLOCK" if self.mitigation.firewall.mode == "dry_run" else "RULE_INSTALLED"
            elif updated["ip"] in rate_limited_ips and updated["status"] == "NORMAL":
                updated["status"] = "SUSPICIOUS"
                updated["mitigation_status"] = "RATE_POLICY_TRACKED"
            nodes.append(updated)
            edges.append({
                "source": updated["ip"],
                "target": "protected-host",
                "status": updated["status"],
                "protocol": updated["protocol"],
                "pps": updated["pps"],
            })

        return {
            "host": {
                "id": "protected-host",
                "label": "NetAegis Protected Host",
                "ip": self.analyzer.last_features.top_dst_ip if self.analyzer.last_features else None,
                "status": "PROTECTED",
                "guardian_state": self.guardian.guardian_state,
                "dai_score": self.guardian.last_status.get("dai_score", 0.0),
                "firewall_mode": self.mitigation.firewall.mode,
            },
            "nodes": nodes,
            "edges": edges,
        }

    def trigger_recovery(self) -> dict[str, Any]:
        """Request Guardian recovery evaluation or step toward NORMAL if workload permits."""
        g_status = self.guardian.evaluate_workload(
            queue_size=self.sniffer.packet_queue.qsize(),
            evidence_storage_mb=self.pcap_manager.storage_usage_mb(),
        )
        rec = g_status.get("recovery", {})
        self.guardian_repo.record_recovery_event(
            from_state=self._previous_guardian_state,
            to_state=g_status["guardian_state"],
            dai_score=float(g_status["dai_score"]),
            restoration_factor=float(rec.get("restoration_factor", 1.0)),
            reason=str(g_status["state_reason"]),
        )
        self.event_repo.record_audit_event(
            "GUARDIAN_RECOVERY_EVALUATED",
            f"Guardian recovery triggered: state={g_status['guardian_state']}",
            "INFO",
            g_status,
        )
        self._previous_guardian_state = str(g_status["guardian_state"])
        return g_status

    def reset_simulation_state(self) -> None:
        self._simulation_status = {
            "active": False,
            "paused": False,
            "scenario": None,
            "steps_completed": 0,
            "steps_total": 0,
            "summary": None,
        }
        self.analyzer.feature_extractor.clear()
        with self.guardian.lock:
            self.guardian.events.clear()
            self.guardian.alert_pressure_tracker.events.clear()
        self._topology_nodes.clear()
        self._latest_snapshot = {}
        self._last_experiment_summary = None

    def _persist_cycle(
        self,
        features: TrafficFeatures,
        threat: ThreatEvent,
        guardian_status: dict[str, Any],
        mitigation_record: dict[str, Any],
        total_latency_ms: float,
        evidence_record: dict[str, Any],
        timeline: dict[str, Any],
    ) -> None:
        self.traffic_repo.record_traffic(
            pps=features.pps,
            bandwidth=features.bps,
            tcp_count=features.tcp_count,
            udp_count=features.udp_count,
            icmp_count=features.icmp_count,
            unique_sources=features.unique_src_ips,
            entropy=features.source_entropy,
            simulation_mode=features.simulation_mode,
            timestamp=features.timestamp,
            timeline=timeline,
        )
        dai_comp = guardian_status.get("dai_components", {})
        res = self.host_resources
        self.guardian_repo.record_guardian_metric(
            guardian_state=str(guardian_status.get("guardian_state", "NORMAL")),
            dai_score=float(guardian_status.get("dai_score", 0.0)),
            cpu_usage=float(res.get("cpu_percent", 0.0)),
            memory_usage=float(res.get("memory_percent", 0.0)),
            queue_pressure=float(dai_comp.get("queue_pressure", 0.0)),
            alert_pressure=float(dai_comp.get("alert_pressure", 0.0)),
            firewall_pressure=float(dai_comp.get("firewall_pressure", 0.0)),
            evidence_pressure=float(dai_comp.get("evidence_pressure", 0.0)),
        )
        self.traffic_repo.record_system_metrics(
            cpu_usage=float(res.get("cpu_percent", 0.0)),
            memory_usage=float(res.get("memory_percent", 0.0)),
            disk_usage=float(res.get("disk_percent", 0.0)),
            queue_size=int(self.sniffer.packet_queue.qsize()),
            processing_latency=total_latency_ms,
        )
        g_state = str(guardian_status.get("guardian_state", "NORMAL"))
        g_dai = float(guardian_status.get("dai_score", 0.0))
        if g_state != self._previous_guardian_state:
            self.guardian_repo.record_decision(
                previous_state=self._previous_guardian_state,
                current_state=g_state,
                decision=mitigation_record.get("action", "MONITOR"),
                dai_score=g_dai,
                reason=str(guardian_status.get("state_reason", "")),
            )
            if g_state == "RECOVERY" or self._previous_guardian_state == "RECOVERY":
                rec = guardian_status.get("recovery", {})
                self.guardian_repo.record_recovery_event(
                    from_state=self._previous_guardian_state,
                    to_state=g_state,
                    dai_score=g_dai,
                    restoration_factor=float(rec.get("restoration_factor", 1.0)),
                    reason=str(guardian_status.get("state_reason", "")),
                )
            self._previous_guardian_state = g_state
        if threat.status != "NORMAL":
            self.event_repo.upsert_incident(
                event_id=threat.event_id,
                timestamp=threat.timestamp,
                attack_type=threat.attack_type,
                risk_score=threat.risk_score,
                confidence=threat.confidence,
                source_ip=threat.source_ip,
                protocol=threat.protocol,
                status=threat.status,
                simulation_mode=threat.simulation_mode,
                details={
                    "explanation": threat.explanation,
                    "risk_level": threat.risk_level,
                    "pps": threat.pps,
                    "distributed_attack": threat.distributed_attack,
                    "unique_sources": threat.unique_sources,
                    "detector_contributions": threat.detector_contributions,
                    "traffic_features": features.model_dump(),
                    "guardian_state": guardian_status["guardian_state"],
                    "guardian_reason": guardian_status["state_reason"],
                    "dai_at_detection": guardian_status["dai_score"],
                    "recovery": guardian_status["recovery"],
                    "mitigation": mitigation_record,
                    "evidence": evidence_record,
                },
            )
            if mitigation_record["action"] not in {"MONITOR"}:
                self.event_repo.record_mitigation(
                    incident_id=threat.event_id,
                    action=mitigation_record["action"],
                    target_ip=mitigation_record.get("target_ip"),
                    mode=mitigation_record["mode"],
                    result=mitigation_record["result"],
                    duration_seconds=int(mitigation_record.get("duration_seconds", 0)),
                    timestamp=mitigation_record["timestamp"],
                )
            self.guardian.record_event("log_write")

    async def run_serialized(self, operation: Callable[..., Any], *args: Any) -> Any:
        """Serialize writes to shared engine state and finish in-flight work on cancellation."""
        async with self._runtime_lock:
            work = asyncio.create_task(asyncio.to_thread(operation, *args))
            try:
                return await asyncio.shield(work)
            except asyncio.CancelledError:
                await work
                raise

    def guardian_status(self) -> dict[str, Any]:
        """Read the latest evaluation without advancing recovery counters."""
        return self.guardian.last_status or self.guardian.get_status()

    async def process_packets_async(
        self,
        packets: list[PacketMetadata],
        synthetic_resources: dict[str, float] | None = None,
        synthetic_workload: dict[str, float] | None = None,
    ) -> dict[str, Any]:
        snapshot = await self.run_serialized(
            self.process_packets,
            packets,
            synthetic_resources,
            synthetic_workload,
        )
        await self.publish_snapshot(snapshot)
        return snapshot

    async def publish_snapshot(self, snapshot: dict[str, Any]) -> None:
        target_hz = float(
            snapshot["guardian"].get("policy", {}).get("websocket_hz", 2.0)
        )
        await self.ws_manager.broadcast(
            await asyncio.to_thread(self._ws_payload, snapshot), target_hz=target_hz
        )

    async def publish_simulation_status(self) -> None:
        await self.ws_manager.broadcast({
            "schema_version": 1,
            "event_type": "simulation_update",
            "timestamp": utc_now_iso(),
            "simulation_mode": self._simulation_status["active"],
            "data": self._simulation_status,
        })

    def _ws_payload(self, snapshot: dict[str, Any]) -> dict[str, Any]:
        recent_incidents = self.event_repo.list_incidents(limit=10)["items"]
        event_type = "traffic_update"
        if snapshot["threat"]["status"] != "NORMAL":
            event_type = "threat_detected"
        previous = snapshot.get("previous_guardian_state")
        if previous and previous != snapshot["guardian"]["guardian_state"]:
            event_type = "guardian_state_changed"

        return {
            "schema_version": 1,
            "event_type": event_type,
            "timestamp": snapshot["timestamp"],
            "input_mode": snapshot["input_mode"],
            "simulation_mode": snapshot["simulation_mode"],
            "pps": snapshot["traffic"]["pps"],
            "bandwidth": snapshot["traffic"]["bps"],
            "tcp_count": snapshot["traffic"]["tcp_count"],
            "udp_count": snapshot["traffic"]["udp_count"],
            "icmp_count": snapshot["traffic"]["icmp_count"],
            "threat": snapshot["threat"],
            "detectors": snapshot["detectors"],
            "dai": snapshot["guardian"]["dai_score"],
            "legacy_dai": snapshot["guardian"]["defense_amplification_index"],
            "guardian_state": snapshot["guardian"]["guardian_state"],
            "guardian": snapshot["guardian"],
            "mitigation": snapshot["mitigation"],
            "topology": snapshot["topology"],
            "cpu_percent": snapshot["guardian"]["resources"]["cpu_percent"],
            "memory_percent": snapshot["guardian"]["resources"]["memory_percent"],
            "queue_pressure": snapshot["guardian"]["dai_components"]["queue_pressure"],
            "recent_incidents": recent_incidents,
            "data": {
                "traffic": snapshot["traffic"],
                "simulation": self._simulation_status,
                "previous_state": previous,
                "reason": snapshot["guardian"]["state_reason"],
                "resources": snapshot["guardian"]["resources"],
                "host_resources": snapshot["host_resources"],
                "guardian_state": snapshot["guardian"]["guardian_state"],
                "dai": snapshot["guardian"]["dai_score"],
                "pps": snapshot["traffic"]["pps"],
                "threat": snapshot["threat"],
                "mitigation": snapshot["mitigation"],
            },
        }

    def _sample_idle(self) -> dict[str, Any]:
        state = self._previous_guardian_state
        status = self.guardian.evaluate_workload(
            queue_size=self.sniffer.packet_queue.qsize(),
            evidence_storage_mb=self.pcap_manager.storage_usage_mb(),
            processing_latency_ms=self.analyzer.last_latency_ms,
            adapt=self.settings.guardian_enabled,
        )
        self.host_resources = status["resources"]
        current = status["guardian_state"]
        if state != current:
            self.guardian_repo.record_decision(state, current, "MONITOR", status["dai_score"], status["state_reason"])
            if "RECOVERY" in (state, current):
                self.guardian_repo.record_recovery_event(
                    state, current, status["dai_score"],
                    status["recovery"]["restoration_factor"], status["state_reason"],
                )
            self._previous_guardian_state = current
        return status

    async def monitor_tick(self) -> None:
        if self._simulation_status["active"]:
            return

        if time.monotonic() >= self._next_maintenance:
            await self.run_serialized(self._maintenance)
            self._next_maintenance = time.monotonic() + 10

        if self.sniffer.mode == "live":
            packets = self.sniffer.drain_packets(max_items=self.sniffer.packet_queue.maxsize)
            await self.process_packets_async(packets)
        else:
            previous = self._previous_guardian_state
            guardian = await self.run_serialized(self._sample_idle)
            if not self._simulation_status["active"]:
                changing = previous != guardian["guardian_state"]
                await self.ws_manager.broadcast({
                    "schema_version": 1,
                    "event_type": "guardian_state_changed" if changing else "resource_update",
                    "timestamp": utc_now_iso(),
                    "simulation_mode": False,
                    "guardian_state": guardian["guardian_state"],
                    "guardian": guardian,
                    "dai": guardian["dai_score"],
                    "data": {
                        "previous_state": previous,
                        "current_state": guardian["guardian_state"],
                        "reason": guardian["state_reason"],
                        "resources": guardian["resources"],
                    },
                })
        self._last_tick = utc_now_iso()
        self._last_monitor_error = None

    def _maintenance(self) -> None:
        cutoff = datetime.now(timezone.utc) - timedelta(seconds=self.analyzer.threat_classifier.dedup_window_seconds)
        self.event_repo.close_inactive(cutoff.isoformat())
        expired = self.mitigation.firewall.cleanup_expired_blocks()
        if expired:
            self.event_repo.record_audit_event("MITIGATION_EXPIRED", "Expired temporary blocks removed", "INFO", {"targets": expired})
        self.mitigation.prune()
        self.pcap_manager.maintain()
        if self.settings.retention_days and time.monotonic() >= self._next_retention:
            self.db.cleanup_older_than(self.settings.retention_days)
            self._next_retention = time.monotonic() + 3600

    def shutdown_firewall(self) -> None:
        """Release tracked live rules when the service stops."""
        for entry in self.mitigation.blocklist.list_active():
            result = self.mitigation.firewall.remove_temporary_block(entry["ip"])
            self.event_repo.record_audit_event(
                "SHUTDOWN_UNBLOCK", f"Released temporary rule for {entry['ip']}",
                "INFO" if result["success"] else "ERROR", result,
            )
