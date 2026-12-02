"""FastAPI routes and WebSocket endpoint for the NetAegis SOC backend and dashboard."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import time
from collections import defaultdict, deque
from ipaddress import ip_address
from datetime import timezone
from typing import Any, Literal

from anyio import CancelScope
from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field

from config.logging_config import get_logger
from core_runtime import NetAegisRuntime
from detection.models import DetectorResult, ThreatEvent
from simulation.scenarios import SCENARIOS
from simulation.traffic_simulator import TrafficSimulator
from storage.database import utc_now_iso

logger = get_logger("dashboard.routes")



class HealthResponse(BaseModel):
    status: Literal["HEALTHY", "DEGRADED"]
    application: str
    detection_engine: dict[str, Any]
    guardian: dict[str, Any]
    database: dict[str, Any]
    firewall_mode: str
    firewall_backend: str
    ml_model: dict[str, Any]
    simulation_enabled: bool


class OverviewResponse(BaseModel):
    model_config = ConfigDict(extra="allow")
    status: Literal["ONLINE", "DEGRADED"]
    simulation_mode: bool
    engine_health: dict[str, int | str | None]
    traffic: dict[str, Any]
    guardian: dict[str, Any]
    topology: dict[str, Any]
    incidents: list[dict[str, Any]]


class TrafficHistoryResponse(BaseModel):
    items: list[dict[str, Any]]
    count: int


class DetectionResponse(BaseModel):
    latest_threat: ThreatEvent | None
    detectors: list[DetectorResult]
    ewma: dict[str, Any]
    attack_distribution: dict[str, int]
    ml: dict[str, Any]


class IncidentPage(BaseModel):
    items: list[dict[str, Any]]
    total: int
    limit: int
    offset: int

class GuardianEventPayload(BaseModel):
    event_type: str
    source_ip: str | None = None


class UnblockPayload(BaseModel):
    ip: str = Field(min_length=3, max_length=64)
    confirmed: bool = False


class DryRunPolicyPayload(BaseModel):
    source_ip: str = Field(min_length=3, max_length=64)
    attack_type: str = Field(default="TCP_SYN_FLOOD_SUSPECTED")
    risk_score: float = Field(ge=0.0, le=100.0)
    confidence: float = Field(ge=0.0, le=1.0)
    pps: float = Field(default=150.0, ge=0.0)


class SimulationStartPayload(BaseModel):
    scenario: str = Field(default="syn_flood")
    duration_seconds: int = Field(default=6, ge=1, le=60)
    intensity: int = Field(default=1, ge=1, le=10)
    source_count: int | None = Field(default=None, ge=1, le=200)


class RateLimiterMiddlewareHelper:
    """In-memory per-client sliding-window API rate limiter."""

    def __init__(self, requests_per_minute: int = 120) -> None:
        self.limit = requests_per_minute
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    def check(self, client_key: str) -> None:
        now = time.monotonic()
        bucket = self._hits[client_key]
        while bucket and now - bucket[0] > 60.0:
            bucket.popleft()
        if len(bucket) >= self.limit:
            raise HTTPException(status_code=429, detail="API rate limit exceeded")
        bucket.append(now)


def build_api_router(runtime: NetAegisRuntime) -> APIRouter:
    """Construct API and WebSocket router bound to a NetAegisRuntime instance."""
    router = APIRouter()
    simulator = TrafficSimulator(runtime)
    rate_limiter = RateLimiterMiddlewareHelper(runtime.settings.api_rate_limit_per_minute)
    recent_mutation_signatures: dict[str, float] = {}

    async def enforce_rate_limit(request: Request) -> None:
        client_host = request.client.host if request.client else "local"
        rate_limiter.check(client_host)

    async def verify_hmac_if_configured(
        request: Request,
        x_netaegis_signature: str | None = Header(default=None),
        x_netaegis_timestamp: str | None = Header(default=None),
    ) -> None:
        secret = runtime.settings.hmac_secret
        if not secret:
            return
        body = await request.body()
        message = body
        if x_netaegis_timestamp:
            try:
                valid_time = abs(time.time() * 1000 - int(x_netaegis_timestamp)) <= 30_000
            except ValueError:
                valid_time = False
            if not valid_time:
                raise HTTPException(status_code=401, detail="Operator signature has expired")
            prefix = f"{x_netaegis_timestamp}:{request.method}:{request.url.path}:"
            message = prefix.encode() + body
        elif runtime.mitigation.firewall.mode == "live":
            raise HTTPException(status_code=401, detail="Live operations require a timestamped operator signature")
        expected = hmac.new(secret.encode("utf-8"), message, hashlib.sha256).hexdigest()
        provided = (x_netaegis_signature or "").strip()
        if not provided or not hmac.compare_digest(expected, provided):
            raise HTTPException(status_code=401, detail="Invalid or missing HMAC signature")
        if x_netaegis_timestamp:
            now = time.monotonic()
            # The timestamp can be 30 s in the future. Keep signatures for its full validity span.
            while recent_mutation_signatures:
                oldest = next(iter(recent_mutation_signatures))
                if recent_mutation_signatures[oldest] > now:
                    break
                recent_mutation_signatures.pop(oldest)
            if expected in recent_mutation_signatures:
                raise HTTPException(status_code=401, detail="Operator signature was already used")
            recent_mutation_signatures[expected] = now + 61.0

    @router.get("/api/health", response_model=HealthResponse, dependencies=[Depends(enforce_rate_limit)])
    async def api_health() -> dict[str, Any]:
        db_ok = await asyncio.to_thread(runtime.db.health_check)
        g_status = await asyncio.to_thread(runtime.guardian_status)
        return {
            "status": "HEALTHY" if db_ok and not runtime._last_monitor_error and not runtime.sniffer.get_stats()["last_error"] else "DEGRADED",
            "application": "NetAegis",
            "detection_engine": {
                "status": "DEGRADED" if runtime._last_monitor_error else "ACTIVE" if runtime._latest_snapshot or runtime.sniffer.mode == "live" else "READY",
                "sniffer": runtime.sniffer.get_stats(),
                "ewma_warmed_up": runtime.analyzer.anomaly_detector.is_warmed_up,
            },
            "guardian": {
                "enabled": runtime.settings.guardian_enabled,
                "state": g_status["guardian_state"],
                "dai_score": g_status["dai_score"],
            },
            "database": {"connected": db_ok, "path": str(runtime.settings.database_path)},
            "firewall_mode": runtime.mitigation.firewall.mode,
            "firewall_backend": runtime.mitigation.firewall.backend,
            "ml_model": runtime.ml_engine.status(),
            "simulation_enabled": runtime.settings.simulation_enabled,
        }

    @router.get("/api/traffic/current", dependencies=[Depends(enforce_rate_limit)])
    async def traffic_current() -> dict[str, Any]:
        if runtime._latest_snapshot:
            return {
                "current": runtime._latest_snapshot["traffic"],
                "latest_threat": runtime._latest_snapshot["threat"],
                "detectors": runtime._latest_snapshot["detectors"],
                "simulation_mode": runtime._latest_snapshot["simulation_mode"],
            }
        return {
            "current": {
                "pps": 0.0,
                "bandwidth": 0.0,
                "tcp_count": 0,
                "udp_count": 0,
                "icmp_count": 0,
                "unique_sources": 0,
                "entropy": 0.0,
                "simulation_mode": False,
            },
            "latest_threat": None,
            "detectors": [],
            "simulation_mode": False,
        }

    @router.get("/api/traffic/history", response_model=TrafficHistoryResponse, dependencies=[Depends(enforce_rate_limit)])
    async def traffic_history(
        limit: int = Query(default=60, ge=1, le=500),
        before: AwareDatetime | None = None,
    ) -> dict[str, Any]:
        cutoff = before.astimezone(timezone.utc).isoformat() if before else None
        items = await asyncio.to_thread(runtime.traffic_repo.get_traffic_history, limit, cutoff)
        return {"items": items, "count": len(items)}

    @router.get("/api/incidents", response_model=IncidentPage, dependencies=[Depends(enforce_rate_limit)])
    async def list_incidents(
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
        attack_type: str | None = Query(default=None),
        status: str | None = Query(default=None),
        severity: Literal["LOW", "MODERATE", "HIGH", "CRITICAL"] | None = None,
        blocked: bool = False,
    ) -> dict[str, Any]:
        risk = runtime.analyzer.risk_scorer
        bounds = {
            "LOW": (-1, risk.low_max), "MODERATE": (risk.low_max, risk.moderate_max),
            "HIGH": (risk.moderate_max, risk.high_max), "CRITICAL": (risk.high_max, 100),
        }
        return await asyncio.to_thread(
            runtime.event_repo.list_incidents, limit, offset, attack_type, status,
            bounds.get(severity), blocked,
        )

    def incident_evidence(incident: dict[str, Any]) -> dict[str, Any] | None:
        stored = incident.get("details", {}).get("evidence")
        evidence = stored or runtime.evidence_collector.get_evidence(incident["event_id"])
        if not evidence:
            return None
        pcap = {**(evidence.get("pcap") or {})}
        path = runtime.pcap_manager.completed_path(pcap)
        active = runtime.pcap_manager.capture_active(pcap.get("incident_id"))
        if path:
            pcap.update(status="CAPTURE_AVAILABLE", file=path.name)
        elif pcap.get("file"):
            pcap.update(status="CAPTURE_PENDING" if active else "CAPTURE_UNAVAILABLE", file=None)
        pcap["available"] = path is not None
        pcap.pop("pid", None)
        return {**evidence, "pcap": pcap}

    @router.get("/api/incidents/{incident_id}", dependencies=[Depends(enforce_rate_limit)])
    async def get_incident(incident_id: str) -> dict[str, Any]:
        incident = await asyncio.to_thread(runtime.event_repo.get_incident, incident_id)
        if not incident:
            raise HTTPException(status_code=404, detail="Incident not found")
        mitigations = await asyncio.to_thread(
            runtime.event_repo.list_mitigations, 50, incident["event_id"]
        )
        evidence = await asyncio.to_thread(incident_evidence, incident)
        return {
            "incident": incident,
            "mitigations": mitigations,
            "evidence": evidence,
        }

    @router.get("/api/guardian/status", dependencies=[Depends(enforce_rate_limit)])
    async def api_guardian_status() -> dict[str, Any]:
        g_status = await asyncio.to_thread(runtime.guardian_status)
        comp = g_status["dai_components"]
        res = g_status["resources"]
        return {
            "guardian_state": g_status["guardian_state"],
            "mode": g_status["mode"],
            "dai": g_status["dai_score"],
            "legacy_dai": g_status["defense_amplification_index"],
            "state_reason": g_status["state_reason"],
            "cpu_percent": res["cpu_percent"],
            "memory_percent": res["memory_percent"],
            "disk_percent": res.get("disk_percent", 0.0),
            "pcap_storage_mb": res.get("pcap_storage_mb", 0.0),
            "queue_pressure": comp["queue_pressure"],
            "alert_pressure": comp["alert_pressure"],
            "firewall_pressure": comp["firewall_pressure"],
            "evidence_pressure": comp["evidence_pressure"],
            "cpu_pressure": comp["cpu_pressure"],
            "memory_pressure": comp["memory_pressure"],
            "alert_telemetry": g_status["alert_telemetry"],
            "policy": g_status["policy"],
            "defense_budget": g_status["defense_budget"],
            "recent_transitions": g_status["recent_transitions"],
            "dai_weights": g_status["dai_weights"],
            "evaluated_at": g_status["evaluated_at"],
            "recovery": g_status["recovery"],
            "metrics": g_status["metrics"],
            "resources": g_status["resources"],
            "simulation_mode": g_status["simulation_mode"],
        }

    @router.get("/api/guardian/history", dependencies=[Depends(enforce_rate_limit)])
    async def api_guardian_history(limit: int = Query(default=60, ge=1, le=500)) -> dict[str, Any]:
        items = await asyncio.to_thread(runtime.guardian_repo.get_history, limit)
        return {"items": items, "count": len(items)}

    @router.get("/api/mitigation/actions", dependencies=[Depends(enforce_rate_limit)])
    async def mitigation_actions(limit: int = Query(default=50, ge=1, le=200)) -> dict[str, Any]:
        actions = await asyncio.to_thread(runtime.event_repo.list_mitigations, limit)
        fw_state = await runtime.run_serialized(runtime.mitigation.firewall.query_rules)
        return {
            "firewall_mode": fw_state["mode"],
            "firewall_backend": fw_state["backend"],
            "active_blocks": fw_state["active_blocks"],
            "rate_limits": runtime.mitigation.rate_limiter.list_active(),
            "successful_actions": fw_state["successful_actions"],
            "failed_actions": fw_state["failed_actions"],
            "actions": actions,
        }

    @router.post(
        "/api/mitigation/unblock",
        dependencies=[Depends(enforce_rate_limit), Depends(verify_hmac_if_configured)],
    )
    async def mitigation_unblock(payload: UnblockPayload) -> dict[str, Any]:
        if not payload.confirmed:
            raise HTTPException(
                status_code=400,
                detail="Manual unblock requires explicit confirmation (confirmed=true).",
            )
        try:
            ip = str(ip_address(payload.ip))
        except ValueError as error:
            raise HTTPException(status_code=422, detail="Invalid IP address") from error
        if runtime.mitigation.firewall.mode == "live" and not runtime.mitigation.validator.validate_ip(ip)[0]:
            raise HTTPException(status_code=403, detail="Protected IP address")
        result = await runtime.run_serialized(runtime.mitigation.firewall.remove_temporary_block, ip)
        if result["success"]:
            runtime.mitigation.rate_limiter.remove(result["ip"])
        await asyncio.to_thread(
            runtime.event_repo.record_mitigation,
            None,
            "MANUAL_UNBLOCK",
            result["ip"],
            result["mode"],
            "SUCCESS" if result["success"] else "FAILED",
            0,
        )
        await asyncio.to_thread(
            runtime.event_repo.record_audit_event,
            "MANUAL_UNBLOCK",
            f"Operator unblocked {result['ip']}",
            "INFO",
            result,
        )
        return result

    @router.post("/api/mitigation/dry-run", dependencies=[Depends(enforce_rate_limit), Depends(verify_hmac_if_configured)])
    async def mitigation_dry_run(payload: DryRunPolicyPayload) -> dict[str, Any]:
        from datetime import datetime, timezone

        risk_level = runtime.analyzer.risk_scorer.risk_level_for(payload.risk_score)
        synthetic_threat = ThreatEvent(
            event_id="dry-run-eval",
            timestamp=datetime.now(timezone.utc).isoformat(),
            attack_type=payload.attack_type,
            confidence=payload.confidence,
            risk_score=payload.risk_score,
            risk_level=risk_level,
            source_ip=payload.source_ip,
            protocol="TCP",
            pps=payload.pps,
            status="CONFIRMED_ATTACK" if payload.risk_score >= 75 else "SUSPICIOUS",
            explanation="Dry-run mitigation policy evaluation",
            simulation_mode=True,
        )
        g_status = await asyncio.to_thread(runtime.guardian_status)
        result = await runtime.run_serialized(
            runtime.mitigation.evaluate_and_mitigate,
            synthetic_threat,
            g_status,
            True,
        )
        await asyncio.to_thread(runtime.event_repo.record_audit_event, "MITIGATION_PREVIEW", result["action"], "INFO", result)
        return result

    @router.get("/api/analytics/summary", dependencies=[Depends(enforce_rate_limit)])
    async def analytics_summary() -> dict[str, Any]:
        attack_sum = await asyncio.to_thread(runtime.attack_stats.summary)
        traffic_sum = await asyncio.to_thread(runtime.traffic_analytics.summary, 60)
        proto_dist = await asyncio.to_thread(runtime.protocol_analytics.distribution)
        return {
            "attacks": attack_sum,
            "traffic": traffic_sum,
            "protocols": proto_dist,
        }

    @router.get("/api/analytics/performance", dependencies=[Depends(enforce_rate_limit)])
    async def analytics_performance() -> dict[str, Any]:
        return await asyncio.to_thread(runtime.performance_metrics.summary)

    @router.get("/api/evidence/{incident_id}", dependencies=[Depends(enforce_rate_limit)])
    async def get_evidence(incident_id: str) -> dict[str, Any]:
        incident = await asyncio.to_thread(runtime.event_repo.get_incident, incident_id)
        if not incident:
            raise HTTPException(status_code=404, detail="Incident not found")
        evidence = await asyncio.to_thread(incident_evidence, incident)
        return {
            "incident_id": incident["event_id"],
            "evidence": evidence or {
                "incident_id": incident["event_id"],
                "evidence_collection_status": "STORED_METADATA_ONLY",
                "details": incident.get("details", {}),
            },
            "pcap_manager": await asyncio.to_thread(runtime.pcap_manager.get_status),
        }

    @router.get("/api/reports/{incident_id}", dependencies=[Depends(enforce_rate_limit)])
    async def get_report(incident_id: str) -> dict[str, Any]:
        incident = await asyncio.to_thread(runtime.event_repo.get_incident, incident_id)
        if not incident:
            raise HTTPException(status_code=404, detail="Incident not found")
        mitigations = await asyncio.to_thread(
            runtime.event_repo.list_mitigations, 50, incident["event_id"]
        )
        g_hist = await asyncio.to_thread(runtime.guardian_repo.get_history, 25)
        evidence = await asyncio.to_thread(incident_evidence, incident)
        return await asyncio.to_thread(
            runtime.report_generator.generate,
            incident,
            mitigations,
            g_hist,
            evidence,
            True,
        )

    @router.post(
        "/api/simulation/start",
        dependencies=[Depends(enforce_rate_limit), Depends(verify_hmac_if_configured)],
    )
    async def simulation_start(payload: SimulationStartPayload) -> dict[str, Any]:
        if not runtime.settings.simulation_enabled:
            raise HTTPException(
                status_code=403,
                detail="Simulation endpoints are disabled when SIMULATION_ENABLED=false",
            )
        if payload.scenario not in SCENARIOS:
            raise HTTPException(status_code=400, detail=f"Unknown scenario: {payload.scenario}")

        if runtime.settings.packet_capture_enabled or runtime.mitigation.firewall.mode != "dry_run":
            raise HTTPException(status_code=409, detail="Simulation requires passive capture off and dry-run firewall mode")
        async with runtime._simulation_control_lock:
            if runtime._simulation_status["active"]:
                raise HTTPException(status_code=409, detail="Stop the current simulation before starting another")
            if runtime._simulation_task:
                await runtime._simulation_task
            runtime._simulation_status.update(
                active=True, paused=False, scenario=payload.scenario, summary=None,
                steps_completed=0, steps_total=payload.duration_seconds,
            )
            def first_step():
                runtime.analyzer.feature_extractor.clear()
                runtime._topology_nodes.clear()
                return simulator.run_step(payload.scenario, payload.intensity, True, payload.source_count)

            try:
                first_snap = await runtime.run_serialized(first_step)
            except BaseException:
                runtime._simulation_status.update(active=False, paused=False)
                raise
            runtime._simulation_status["steps_completed"] = 1
            if payload.duration_seconds > 1:
                runtime._simulation_task = asyncio.create_task(
                    simulator.run_scenario_async(
                        payload.scenario, payload.duration_seconds - 1,
                        payload.intensity, payload.source_count, initial_step_done=1,
                    )
                )
            else:
                runtime._simulation_status["active"] = False
                await asyncio.to_thread(
                    runtime.guardian_repo.record_experiment_result, runtime._last_experiment_summary
                )
            await asyncio.to_thread(runtime.event_repo.record_audit_event, "SIMULATION_STARTED", payload.scenario, "INFO", payload.model_dump())
            await runtime.publish_snapshot(first_snap)
            await runtime.publish_simulation_status()
        return {
            "status": "STARTED",
            "scenario": payload.scenario,
            "simulation_mode": True,
            "initial_result": {
                "pps": first_snap["traffic"]["pps"],
                "attack_type": first_snap["threat"]["attack_type"],
                "risk_score": first_snap["threat"]["risk_score"],
                "guardian_state": first_snap["guardian"]["guardian_state"],
                "dai_score": first_snap["guardian"]["dai_score"],
                "mitigation_action": first_snap["mitigation"]["action"],
            },
            "summary": runtime._simulation_status.get("summary"),
        }

    @router.post("/api/simulation/pause", dependencies=[Depends(enforce_rate_limit), Depends(verify_hmac_if_configured)])
    async def simulation_pause() -> dict[str, Any]:
        if not runtime.settings.simulation_enabled:
            raise HTTPException(status_code=403, detail="Simulation endpoints disabled")
        async with runtime._simulation_control_lock:
            if not runtime._simulation_status["active"]:
                raise HTTPException(status_code=409, detail="No active simulation")
            runtime._simulation_status["paused"] = True
            await asyncio.to_thread(runtime.event_repo.record_audit_event, "SIMULATION_PAUSED", "Simulation paused", "INFO")
            await runtime.publish_simulation_status()
            return {"status": "PAUSED", "simulation": runtime._simulation_status}

    @router.post("/api/simulation/resume", dependencies=[Depends(enforce_rate_limit), Depends(verify_hmac_if_configured)])
    async def simulation_resume() -> dict[str, Any]:
        async with runtime._simulation_control_lock:
            if not runtime._simulation_status["active"]:
                raise HTTPException(status_code=409, detail="No active simulation")
            runtime._simulation_status["paused"] = False
            await asyncio.to_thread(runtime.event_repo.record_audit_event, "SIMULATION_RESUMED", "Simulation resumed", "INFO")
            await runtime.publish_simulation_status()
            return {"status": "RESUMED", "simulation": runtime._simulation_status}

    async def stop_simulation_task() -> None:
        runtime._simulation_status.update(active=False, paused=False)
        if runtime._simulation_task:
            await runtime._simulation_task
            runtime._simulation_task = None

    @router.post("/api/simulation/reset", dependencies=[Depends(enforce_rate_limit), Depends(verify_hmac_if_configured)])
    async def simulation_reset() -> dict[str, Any]:
        if not runtime.settings.simulation_enabled or runtime.settings.packet_capture_enabled:
            raise HTTPException(status_code=403, detail="Simulation reset unavailable")
        async with runtime._simulation_control_lock:
            await stop_simulation_task()
            await runtime.run_serialized(runtime.reset_simulation_state)
            await asyncio.to_thread(runtime.event_repo.record_audit_event, "SIMULATION_RESET", "Simulation reset", "INFO")
            await runtime.publish_simulation_status()
            return {"status": "RESET", "simulation": runtime._simulation_status}

    @router.post("/api/simulation/stop", dependencies=[Depends(enforce_rate_limit), Depends(verify_hmac_if_configured)])
    async def simulation_stop() -> dict[str, Any]:
        async with runtime._simulation_control_lock:
            await stop_simulation_task()
            await runtime.publish_simulation_status()
            await asyncio.to_thread(runtime.event_repo.record_audit_event, "SIMULATION_STOPPED", "Simulation stopped", "INFO")
            return {"status": "STOPPED", "simulation": runtime._simulation_status}

    @router.get("/api/simulation/status", dependencies=[Depends(enforce_rate_limit)])
    async def simulation_status() -> dict[str, Any]:
        experiments = await asyncio.to_thread(runtime.guardian_repo.list_experiment_results, 10)
        return {
            "simulation_enabled": runtime.settings.simulation_enabled,
            "status": runtime._simulation_status,
            "last_summary": runtime._last_experiment_summary,
            "recent_experiments": experiments,
            "scenarios": SCENARIOS,
        }

    # --- Unified Part 6 Enterprise SOC API endpoints ---
    @router.get("/api/overview", response_model=OverviewResponse, dependencies=[Depends(enforce_rate_limit)])
    async def api_overview() -> dict[str, Any]:
        db_ok = await asyncio.to_thread(runtime.db.health_check)
        g_status = await asyncio.to_thread(runtime.guardian_status)
        atk_sum = await asyncio.to_thread(runtime.attack_stats.summary)
        fw_state = await runtime.run_serialized(runtime.mitigation.firewall.query_rules)
        incidents = await asyncio.to_thread(runtime.event_repo.list_incidents, 15, 0)
        traffic_hist = await asyncio.to_thread(runtime.traffic_repo.get_traffic_history, 30)
        g_hist = await asyncio.to_thread(runtime.guardian_repo.get_history, 30)
        decisions = await asyncio.to_thread(runtime.guardian_repo.list_decisions, 20)

        snap = runtime._latest_snapshot
        sniffer = runtime.sniffer.get_stats()
        failed = bool(runtime._last_monitor_error or sniffer["last_error"])
        detection_status = "DEGRADED" if failed else "ACTIVE" if snap or sniffer["mode"] == "live" else "READY"
        det_health = 0 if failed else 100
        guard_health = 100 if runtime.settings.guardian_enabled else 0
        mit_total = fw_state["successful_actions"] + fw_state["failed_actions"]
        mit_health = (
            round((fw_state["successful_actions"] / mit_total) * 100)
            if mit_total > 0
            else None
        )
        ev_health = 100 if db_ok and runtime.settings.pcap_dir.is_dir() else 0

        return {
            "status": "ONLINE" if db_ok and not failed else "DEGRADED",
            "detection_status": detection_status,
            "sniffer": sniffer,
            "input_mode": snap.get("input_mode") or ("live_capture" if sniffer["mode"] == "live" else "idle"),
            "capture_active": sniffer["mode"] == "live",
            "resources": runtime.host_resources,
            "simulation": runtime._simulation_status,
            "simulation_mode": bool(
                snap.get("simulation_mode", False) or g_status.get("simulation_mode", False)
            ),
            "engine_health": {
                "detection_pct": det_health,
                "guardian_pct": guard_health,
                "mitigation_pct": mit_health,
                "evidence_pct": ev_health,
                "detection_basis": "Runtime readiness and capture errors",
                "guardian_basis": "Guardian configuration readiness",
                "mitigation_basis": "Recorded firewall operation success share for the configured mode",
                "evidence_basis": "Metadata database and evidence directory readiness",
            },
            "traffic": snap.get("traffic") or await traffic_current(),
            "detectors": snap.get("detectors", []),
            "threat": snap.get("threat"),
            "topology": await runtime.run_serialized(runtime.get_topology),
            "guardian": g_status,
            "guardian_decisions": decisions,
            "mitigation": {
                "firewall_mode": fw_state["mode"],
                "firewall_backend": fw_state["backend"],
                "active_blocks": fw_state["active_blocks"],
                "rate_limits": runtime.mitigation.rate_limiter.list_active(),
                "successful_actions": fw_state["successful_actions"],
                "failed_actions": fw_state["failed_actions"],
                "latest": snap.get("mitigation"),
            },
            "attacks": atk_sum,
            "incidents": incidents["items"],
            "traffic_history": traffic_hist,
            "guardian_history": g_hist,
            "ml": runtime.ml_engine.status(),
        }

    @router.get("/api/traffic", dependencies=[Depends(enforce_rate_limit)])
    async def api_traffic(limit: int = Query(default=60, ge=1, le=500)) -> dict[str, Any]:
        cur = await traffic_current()
        hist = await asyncio.to_thread(runtime.traffic_repo.get_traffic_history, limit)
        proto = await asyncio.to_thread(runtime.protocol_analytics.distribution)
        return {
            "current": cur["current"],
            "simulation_mode": cur["simulation_mode"],
            "history": hist,
            "protocol_distribution": proto,
            "topology": await runtime.run_serialized(runtime.get_topology),
        }

    @router.get("/api/detection", response_model=DetectionResponse, dependencies=[Depends(enforce_rate_limit)])
    async def api_detection() -> dict[str, Any]:
        snap = runtime._latest_snapshot
        ewma = runtime.analyzer.anomaly_detector
        atk_sum = await asyncio.to_thread(runtime.attack_stats.summary)
        return {
            "latest_threat": snap.get("threat"),
            "detectors": snap.get("detectors", []),
            "ewma": {
                "alpha": ewma.alpha,
                "warmup_windows": ewma.warmup_windows,
                "windows_observed": ewma.windows_observed,
                "warmed_up": ewma.is_warmed_up,
                "baseline_mean_pps": round(ewma.mean_pps or 0.0, 3),
                "std_dev": round(ewma.std_dev, 3),
                "dynamic_threshold": ewma.dynamic_threshold,
            },
            "attack_distribution": atk_sum["attack_distribution"],
            "ml": runtime.ml_engine.status(),
        }

    @router.get("/api/guardian", dependencies=[Depends(enforce_rate_limit)])
    async def api_guardian(limit: int = Query(default=60, ge=1, le=500)) -> dict[str, Any]:
        status = await api_guardian_status()
        history = await asyncio.to_thread(runtime.guardian_repo.get_history, limit)
        decisions = await asyncio.to_thread(runtime.guardian_repo.list_decisions, 30)
        recoveries = await asyncio.to_thread(runtime.guardian_repo.list_recovery_events, 20)
        return {
            **status,
            "history": history,
            "decisions": decisions,
            "recovery_events": recoveries,
        }

    @router.post(
        "/api/guardian/recovery",
        dependencies=[Depends(enforce_rate_limit), Depends(verify_hmac_if_configured)],
    )
    async def api_guardian_recovery() -> dict[str, Any]:
        if not runtime.settings.guardian_enabled or runtime._simulation_status["active"]:
            raise HTTPException(status_code=409, detail="Recovery evaluation requires an enabled, idle Guardian")
        g_status = await runtime.run_serialized(runtime.trigger_recovery)
        await runtime.ws_manager.broadcast(
            {
                "event_type": "recovery_event",
                "schema_version": 1,
                "timestamp": utc_now_iso(),
                "simulation_mode": g_status["simulation_mode"],
                "dai": g_status["dai_score"],
                "guardian_state": g_status["guardian_state"],
                "guardian": g_status,
                "data": {
                    "current_state": g_status["guardian_state"],
                    "reason": g_status["state_reason"],
                    "recovery": g_status["recovery"],
                },
            },
            target_hz=5.0,
        )
        return {"status": "RECOVERY_EVALUATED", "guardian": g_status}

    @router.get("/api/mitigation", dependencies=[Depends(enforce_rate_limit)])
    async def api_mitigation(limit: int = Query(default=50, ge=1, le=200)) -> dict[str, Any]:
        return await mitigation_actions(limit=limit)

    @router.get("/api/resources", dependencies=[Depends(enforce_rate_limit)])
    async def api_resources(limit: int = Query(default=60, ge=1, le=300)) -> dict[str, Any]:
        g_status = await asyncio.to_thread(runtime.guardian_status)
        sys_hist = await asyncio.to_thread(runtime.traffic_repo.get_system_history, limit)
        return {
            "resources": runtime.host_resources,
            "alert_telemetry": g_status["alert_telemetry"],
            "sniffer": runtime.sniffer.get_stats(),
            "history": sys_hist,
        }

    @router.get("/api/analytics", dependencies=[Depends(enforce_rate_limit)])
    async def api_analytics() -> dict[str, Any]:
        summary = await analytics_summary()
        perf = await analytics_performance()
        experiments = await asyncio.to_thread(runtime.guardian_repo.list_experiment_results, 20)
        return {
            **summary,
            "performance": perf,
            "experiments": experiments,
            "system_history": await asyncio.to_thread(runtime.traffic_repo.get_system_history, 60),
            "guardian_history": await asyncio.to_thread(runtime.guardian_repo.get_history, 60),
        }

    @router.get("/api/evidence", dependencies=[Depends(enforce_rate_limit)])
    async def api_evidence_list(limit: int = Query(default=30, ge=1, le=200)) -> dict[str, Any]:
        incidents = await asyncio.to_thread(runtime.event_repo.list_incidents, limit, 0)
        records = []
        for inc in incidents["items"]:
            ev = await asyncio.to_thread(incident_evidence, inc)
            pcap_info = (ev or {}).get("pcap") or {}
            pcap_exists = bool(pcap_info.get("available"))
            records.append({
                "incident_id": inc["event_id"],
                "timestamp": inc["timestamp"],
                "attack_type": inc["attack_type"],
                "risk_score": inc["risk_score"],
                "status": inc["status"],
                "evidence_status": (ev or {}).get("evidence_collection_status", "STORED_METADATA_ONLY"),
                "pcap_available": pcap_exists,
                "pcap_status": pcap_info.get("status", "DISABLED_METADATA_ONLY"),
            })
        return {
            "items": records,
            "pcap_manager": await asyncio.to_thread(runtime.pcap_manager.get_status),
        }

    @router.get("/api/evidence/{incident_id}/pcap", dependencies=[Depends(enforce_rate_limit)])
    async def download_incident_pcap(incident_id: str, request: Request):
        secret = runtime.settings.hmac_secret
        nonce = request.headers.get("x-netaegis-timestamp", "")
        provided = request.headers.get("x-netaegis-signature", "")
        try:
            timely = abs(time.time() * 1000 - int(nonce)) <= 30_000
        except ValueError:
            timely = False
        message = f"{nonce}:GET:{request.url.path}".encode()
        signature = hmac.new(secret.encode(), message, hashlib.sha256).hexdigest()
        if not secret or not timely or not hmac.compare_digest(provided, signature):
            raise HTTPException(status_code=401, detail="A current operator signature is required for PCAP access")
        incident = await asyncio.to_thread(runtime.event_repo.get_incident, incident_id)
        evidence = (incident or {}).get("details", {}).get("evidence") or {}
        path = await asyncio.to_thread(runtime.pcap_manager.completed_path, evidence.get("pcap") or {})
        if not path:
            raise HTTPException(status_code=404, detail="No completed PCAP capture is available")
        await asyncio.to_thread(runtime.event_repo.record_audit_event, "PCAP_DOWNLOADED", f"Incident {incident_id}", "INFO", {})
        return FileResponse(path, filename=path.name, media_type="application/vnd.tcpdump.pcap")

    @router.get("/api/reports/incidents/{incident_id}", dependencies=[Depends(enforce_rate_limit)])
    async def get_incident_report_alias(incident_id: str) -> dict[str, Any]:
        return await get_report(incident_id)

    @router.get("/api/settings", dependencies=[Depends(enforce_rate_limit)])
    async def api_settings() -> dict[str, Any]:
        s = runtime.settings
        # Explicitly exclude any secrets (such as hmac_secret) from API responses
        return {
            "app_host": s.app_host,
            "app_port": s.app_port,
            "app_env": s.app_env,
            "network_interface": s.network_interface,
            "packet_capture_enabled": s.packet_capture_enabled,
            "simulation_enabled": s.simulation_enabled,
            "detection_window_seconds": s.detection_window_seconds,
            "ewma_alpha": s.ewma_alpha,
            "ewma_warmup_windows": s.ewma_warmup_windows,
            "firewall_mode": s.firewall_mode,
            "firewall_backend": s.firewall_backend,
            "guardian_enabled": s.guardian_enabled,
            "guardian_window_seconds": s.guardian_window_seconds,
            "dai_watch_threshold": s.dai_watch_threshold,
            "dai_guarded_threshold": s.dai_guarded_threshold,
            "dai_recovery_threshold": s.dai_recovery_threshold,
            "max_guardian_events": s.max_guardian_events,
            "max_alert_queue": s.max_alert_queue,
            "pcap_enabled": s.pcap_enabled,
            "max_pcap_storage_mb": s.max_pcap_storage_mb,
            "pcap_retention_files": s.pcap_retention_files,
            "database_retention_days": s.retention_days,
            "ml_enabled": s.ml_enabled,
            "hmac_configured": bool(s.hmac_secret),
            "api_rate_limit_per_minute": s.api_rate_limit_per_minute,
            "cors_origins": s.cors_origins,
            "thresholds": s.thresholds,
        }

    @router.get("/api/events", dependencies=[Depends(enforce_rate_limit)])
    async def api_events(limit: int = Query(default=50, ge=1, le=200)) -> dict[str, Any]:
        audit = await asyncio.to_thread(runtime.event_repo.list_audit_events, limit)
        decisions = await asyncio.to_thread(runtime.guardian_repo.list_decisions, limit)
        recoveries = await asyncio.to_thread(runtime.guardian_repo.list_recovery_events, limit)
        return {
            "audit_events": audit,
            "guardian_decisions": decisions,
            "recovery_events": recoveries,
        }

    # Compatibility endpoints alongside /api/*
    @router.get("/guardian/status", dependencies=[Depends(enforce_rate_limit)])
    async def compat_guardian_status() -> dict[str, Any]:
        return await asyncio.to_thread(runtime.guardian_status)

    @router.post(
        "/guardian/event",
        dependencies=[Depends(enforce_rate_limit), Depends(verify_hmac_if_configured)],
    )
    async def compat_guardian_event(payload: GuardianEventPayload) -> dict[str, str]:
        try:
            await asyncio.to_thread(
                runtime.guardian.record_event, payload.event_type, payload.source_ip
            )
            status = await asyncio.to_thread(runtime.guardian_status)
        except ValueError as err:
            raise HTTPException(status_code=400, detail=str(err)) from err
        return {"status": "RECORDED", "guardian_mode": status["mode"]}

    async def _serve_websocket(websocket: WebSocket) -> None:
        origin = websocket.headers.get("origin")
        if origin and origin not in runtime.settings.cors_origins:
            await websocket.close(code=1008)
            return
        queue = await runtime.ws_manager.connect(websocket)
        incoming = asyncio.create_task(websocket.receive())
        next_message = asyncio.create_task(queue.get())
        try:
            snapshot = runtime._latest_snapshot
            if snapshot:
                initial = await asyncio.to_thread(runtime._ws_payload, snapshot)
                initial.update(event_type="initial_state", guardian=runtime.guardian_status())
            else:
                guardian = runtime.guardian_status()
                initial = {
                    "schema_version": 1,
                    "event_type": "initial_state",
                    "timestamp": utc_now_iso(),
                    "simulation_mode": False,
                    "guardian_state": guardian["guardian_state"],
                    "guardian": guardian,
                    "data": {"simulation": runtime._simulation_status},
                }
            await asyncio.wait_for(websocket.send_json(initial), timeout=5)
            while True:
                done, _ = await asyncio.wait(
                    (incoming, next_message), timeout=15, return_when=asyncio.FIRST_COMPLETED
                )
                if incoming in done:
                    if incoming.result()["type"] == "websocket.disconnect":
                        break
                    incoming = asyncio.create_task(websocket.receive())
                if next_message in done:
                    await asyncio.wait_for(websocket.send_text(next_message.result()), timeout=5)
                    next_message = asyncio.create_task(queue.get())
                elif not done:
                    await asyncio.wait_for(websocket.send_json({
                        "schema_version": 1, "event_type": "heartbeat", "type": "heartbeat",
                        "timestamp": utc_now_iso(), "data": {},
                    }), timeout=5)
        except (WebSocketDisconnect, TimeoutError, OSError):
            pass
        finally:
            incoming.cancel()
            next_message.cancel()
            with CancelScope(shield=True):
                await runtime.ws_manager.disconnect(websocket)
                await asyncio.gather(incoming, next_message, return_exceptions=True)

    @router.websocket("/ws/live")
    async def ws_live(websocket: WebSocket) -> None:
        await _serve_websocket(websocket)

    @router.websocket("/ws/dashboard")
    async def ws_dashboard(websocket: WebSocket) -> None:
        await _serve_websocket(websocket)

    return router
