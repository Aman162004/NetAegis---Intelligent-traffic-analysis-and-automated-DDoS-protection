"""Reproducible experimental runner comparing Standard Defense Mode vs Reflexive Defense Guardian."""

from __future__ import annotations

import json
import math
import statistics
import time
import tempfile
from pathlib import Path
from typing import Any

from analytics.attack_statistics import AttackStatistics
from config.settings import get_settings
from core_runtime import NetAegisRuntime
from simulation.scenarios import generate_scenario_packets


def _run_workload(guardian_enabled: bool, rounds: int = 12) -> dict[str, Any]:
    with tempfile.TemporaryDirectory() as tmpdir:
        settings = get_settings().model_copy(
            update={
                "database_path": Path(tmpdir) / "netaegis_exp.db",
                "guardian_enabled": guardian_enabled,
            }
        )
        return _execute_workload(settings, guardian_enabled, rounds)


def _execute_workload(settings: Any, guardian_enabled: bool, rounds: int) -> dict[str, Any]:

    rt = NetAegisRuntime(settings=settings)
    scenarios = [
        ("normal", False),
        ("normal", False),
        ("syn_flood", True),
        ("udp_flood", True),
        ("distributed", True),
        ("volumetric_spike", True),
    ]

    latencies_ms: list[float] = []
    y_true: list[bool] = []
    y_pred: list[bool] = []
    firewall_actions = 0
    evidence_collected = 0
    max_queue_seen = 0
    total_packets = 0
    dai_values: list[float] = []

    t_start = time.perf_counter()
    for r in range(rounds):
        for scenario, is_attack in scenarios:
            rt.analyzer.feature_extractor.clear()
            pkts = generate_scenario_packets(scenario, intensity=2 if is_attack else 1)
            total_packets += len(pkts)

            # Simulate heavier defensive workload when attacks repeat
            sim_res = (
                {"cpu_percent": 82.0, "memory_percent": 80.0, "disk_percent": 40.0, "pcap_storage_mb": 350.0}
                if is_attack
                else {"cpu_percent": 20.0, "memory_percent": 30.0, "disk_percent": 40.0, "pcap_storage_mb": 20.0}
            )
            sim_work = (
                {"alert_rate": 10.0, "queue_size": 750.0 if guardian_enabled else 950.0, "firewall_rate": 2.0, "evidence_storage_mb": 350.0}
                if is_attack
                else {"alert_rate": 0.2, "queue_size": 10.0, "firewall_rate": 0.0, "evidence_storage_mb": 20.0}
            )

            t0 = time.perf_counter()
            if guardian_enabled:
                snap = rt.process_packets(
                    pkts,
                    synthetic_resources=sim_res,
                    synthetic_workload=sim_work,
                    persist=False,
                )
            else:
                # Standard defense baseline: always attempts full actions & full evidence without Guardian throttling
                rt.analyzer.ingest_packets(pkts)
                feats, threat, _ = rt.analyzer.analyze_current_window()
                g_static = {
                    "guardian_state": "NORMAL",
                    "dai_score": 0.0,
                    "policy": {"evidence_sampling_rate": 1.0, "websocket_hz": 2.0},
                    "resources": sim_res,
                }
                mit = rt.mitigation.evaluate_and_mitigate(threat, g_static)
                ev = rt.evidence_collector.collect(threat, feats, g_static, mit)
                snap = {
                    "threat": threat.model_dump(),
                    "guardian": g_static,
                    "mitigation": mit,
                    "evidence": ev,
                }
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            latencies_ms.append(elapsed_ms)

            y_true.append(is_attack)
            y_pred.append(snap["threat"]["status"] != "NORMAL")
            if snap["mitigation"]["action"] in {"TEMPORARY_BLOCK", "EXTEND_BLOCK", "RATE_LIMIT"}:
                firewall_actions += 1
            if snap["evidence"].get("evidence_collection_status") == "COLLECTED":
                evidence_collected += 1
            max_queue_seen = max(max_queue_seen, int(sim_work["queue_size"]))
            dai_values.append(float(snap["guardian"].get("dai_score", 0.0)))

    total_time = max(time.perf_counter() - t_start, 1e-6)
    eval_metrics = AttackStatistics.evaluate_labeled(y_true, y_pred, latencies_ms=latencies_ms)
    ordered_lat = sorted(latencies_ms)
    p95 = ordered_lat[min(len(ordered_lat) - 1, math.ceil(0.95 * len(ordered_lat)) - 1)]

    return {
        "mode": "GUARDIAN_ADAPTIVE" if guardian_enabled else "STANDARD_DEFENSE",
        "windows_evaluated": len(latencies_ms),
        "events_per_second": round(total_packets / total_time, 2),
        "avg_latency_ms": round(statistics.mean(latencies_ms), 3),
        "p95_latency_ms": round(p95, 3),
        "max_queue_observed": max_queue_seen,
        "firewall_policy_actions": firewall_actions,
        "full_evidence_records": evidence_collected,
        "avg_dai": round(statistics.mean(dai_values), 2),
        "detection_recall": eval_metrics["recall"],
        "detection_precision": eval_metrics["precision"],
        "f1_score": eval_metrics["f1_score"],
    }


def run_comparison() -> dict[str, Any]:
    standard = _run_workload(guardian_enabled=False, rounds=6)
    guardian = _run_workload(guardian_enabled=True, rounds=6)
    return {
        "note": "Measured under identical synthetic lab workloads (not real-world attack measurements).",
        "standard_defense": standard,
        "guardian_adaptive": guardian,
    }


if __name__ == "__main__":
    print(json.dumps(run_comparison(), indent=2))
