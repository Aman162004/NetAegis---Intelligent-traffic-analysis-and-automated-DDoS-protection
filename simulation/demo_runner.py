"""End-to-end demonstration runner executing NetAegis detection, Guardian, mitigation, and recovery."""

from __future__ import annotations

import json
from typing import Any

from core_runtime import NetAegisRuntime
from simulation.traffic_simulator import TrafficSimulator


def run_demo(runtime: NetAegisRuntime | None = None) -> list[dict[str, Any]]:
    """Run a deterministic sequence of scenarios across the full pipeline."""
    rt = runtime or NetAegisRuntime()
    sim = TrafficSimulator(rt)
    stages = [
        ("normal", 1),
        ("syn_flood", 1),
        ("distributed", 1),
        ("high_workload", 1),
        ("recovery", 1),
        ("recovery", 1),
        ("recovery", 1),
    ]
    summary: list[dict[str, Any]] = []
    for scenario, intensity in stages:
        if scenario != "recovery":
            rt.analyzer.feature_extractor.clear()
        snap = sim.run_step(scenario, intensity=intensity, persist=True)
        summary.append({
            "scenario": scenario,
            "pps": snap["traffic"]["pps"],
            "attack_type": snap["threat"]["attack_type"],
            "risk_score": snap["threat"]["risk_score"],
            "confidence": snap["threat"]["confidence"],
            "guardian_state": snap["guardian"]["guardian_state"],
            "dai_score": snap["guardian"]["dai_score"],
            "mitigation_action": snap["mitigation"]["action"],
            "simulation_mode": snap["simulation_mode"],
        })
    return summary


if __name__ == "__main__":
    print(json.dumps(run_demo(), indent=2))
