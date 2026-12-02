"""Safe event-based traffic and workload simulator routed through NetAegisRuntime."""

from __future__ import annotations

import asyncio
import time
from datetime import datetime, timezone
from typing import Any

from core_runtime import NetAegisRuntime
from defense_guardian.resource_monitor import get_process_memory_mb
import psutil
from simulation.scenarios import SCENARIOS, generate_scenario_packets


class TrafficSimulator:
    """Feeds synthetic scenarios through the actual detection, Guardian, mitigation, and storage pipeline."""

    def __init__(self, runtime: NetAegisRuntime) -> None:
        self.runtime = runtime

    def _prepare_overrides(
        self, scenario: str
    ) -> tuple[dict[str, float] | None, dict[str, float] | None]:
        synthetic_resources: dict[str, float] | None = None
        synthetic_workload: dict[str, float] | None = None

        if scenario == "high_workload":
            synthetic_resources = {
                "cpu_percent": 90.0,
                "memory_percent": 88.0,
                "disk_percent": 45.0,
                "pcap_storage_mb": 420.0,
            }
            synthetic_workload = {
                "alert_rate": 12.0,
                "queue_size": 900.0,
                "firewall_rate": 2.5,
                "evidence_storage_mb": 420.0,
            }
        elif scenario == "duplicate_alerts":
            for _ in range(25):
                self.runtime.guardian.record_event(
                    "alert", source_ip="203.0.113.55", duplicate=True, latency_ms=2.5
                )
            synthetic_workload = {
                "alert_rate": 6.5,
                "queue_size": 450.0,
                "firewall_rate": 0.5,
                "evidence_storage_mb": 50.0,
            }
        elif scenario == "recovery":
            self.runtime.analyzer.feature_extractor.clear()
            with self.runtime.guardian.lock:
                self.runtime.guardian.events.clear()
                self.runtime.guardian.alert_pressure_tracker.events.clear()
            synthetic_resources = {
                "cpu_percent": 15.0,
                "memory_percent": 25.0,
                "disk_percent": 30.0,
                "pcap_storage_mb": 10.0,
            }
            synthetic_workload = {
                "alert_rate": 0.1,
                "queue_size": 5.0,
                "firewall_rate": 0.0,
                "evidence_storage_mb": 10.0,
            }
        return synthetic_resources, synthetic_workload

    def run_step(
        self,
        scenario: str,
        intensity: int = 1,
        persist: bool = True,
        source_count: int | None = None,
    ) -> dict[str, Any]:
        packets = generate_scenario_packets(
            scenario,
            intensity=intensity,
            now_ts=time.time(),
            source_count=source_count,
        )
        synthetic_resources, synthetic_workload = self._prepare_overrides(scenario)

        snap = self.runtime.process_packets(
            packets,
            synthetic_resources=synthetic_resources,
            synthetic_workload=synthetic_workload,
            persist=persist,
        )
        self._update_experiment_summary(scenario, len(packets), snap, persist=persist)
        return snap

    def _update_experiment_summary(
        self, scenario: str, packet_count: int, snap: dict[str, Any], persist: bool = True
    ) -> None:
        gt_attack = bool(SCENARIOS.get(scenario, {}).get("ground_truth_attack", False))
        predicted_attack = snap["threat"]["status"] != "NORMAL"
        summary = self.runtime._simulation_status.get("summary")
        if not isinstance(summary, dict):
            summary = {
                "scenario": scenario,
                "ground_truth_attack": gt_attack,
                "total_generated_events": 0,
                "windows_evaluated": 0,
                "detected_events": 0,
                "correctly_classified": 0,
                "false_positives": 0,
                "avg_detection_latency_ms": 0.0,
                "avg_mitigation_latency_ms": 0.0,
                "cpu_usage": 0.0,
                "memory_usage": 0.0,
                "final_guardian_state": "NORMAL",
            }
            self.runtime._simulation_status["summary"] = summary
        n = summary["windows_evaluated"] + 1
        det_lat = float(snap.get("detection_latency_ms", snap.get("processing_latency_ms", 0.0)))
        mit_lat = float(snap.get("mitigation_latency_ms", 0.0))

        summary["scenario"] = scenario
        summary["ground_truth_attack"] = gt_attack
        summary["total_generated_events"] += packet_count
        summary["windows_evaluated"] = n
        if predicted_attack:
            summary["detected_events"] += 1
        if predicted_attack == gt_attack:
            summary["correctly_classified"] += 1
        if predicted_attack and not gt_attack:
            summary["false_positives"] += 1
        summary["avg_detection_latency_ms"] = round(
            ((summary["avg_detection_latency_ms"] * (n - 1)) + det_lat) / n, 3
        )
        summary["avg_mitigation_latency_ms"] = round(
            ((summary["avg_mitigation_latency_ms"] * (n - 1)) + mit_lat) / n, 3
        )
        summary["cpu_usage"] = psutil.cpu_percent()
        summary["memory_usage"] = psutil.virtual_memory().percent
        summary["process_memory_mb"] = get_process_memory_mb()
        summary["final_guardian_state"] = str(snap["guardian"]["guardian_state"])
        if persist:
            summary["timestamp"] = datetime.now(timezone.utc).isoformat()
            self.runtime._last_experiment_summary = dict(summary)

    async def run_scenario_async(
        self,
        scenario: str,
        duration_seconds: int = 5,
        intensity: int = 1,
        source_count: int | None = None,
        initial_step_done: int = 0,
    ) -> list[dict[str, Any]]:
        if scenario not in SCENARIOS:
            raise ValueError(f"Unknown scenario '{scenario}'")

        steps = max(1, int(duration_seconds))
        if not initial_step_done:
            self.runtime._simulation_status.update(active=True, paused=False, summary=None)
        self.runtime._simulation_status["scenario"] = scenario
        self.runtime._simulation_status["steps_total"] = steps + initial_step_done

        results: list[dict[str, Any]] = []
        try:
            for idx in range(steps):
                await asyncio.sleep(1)
                while self.runtime._simulation_status["active"] and self.runtime._simulation_status["paused"]:
                    await asyncio.sleep(0.15)
                if not self.runtime._simulation_status["active"]:
                    break
                snap = await self.runtime.run_serialized(
                    self.run_step, scenario, intensity, True, source_count
                )
                results.append(snap)
                self.runtime._simulation_status["steps_completed"] = initial_step_done + idx + 1
                await self.runtime.publish_snapshot(snap)
        finally:
            self.runtime._simulation_status.update(active=False, paused=False)
            if self.runtime._last_experiment_summary:
                await asyncio.to_thread(
                    self.runtime.guardian_repo.record_experiment_result,
                    self.runtime._last_experiment_summary,
                )
            await self.runtime.publish_simulation_status()
        return results
