"""Paced, resource-bounded synthetic stability run across the production runtime."""
from __future__ import annotations

import argparse
import csv
import sqlite3
import tempfile
import time
from contextlib import closing
from pathlib import Path

import psutil

from core_runtime import NetAegisRuntime
from simulation.scenarios import generate_scenario_packets
from validation.common import ARTIFACTS, close_validation_logs, settings_for, write_json


def run(seconds: int, output: Path) -> None:
    if not 1 <= seconds <= 1800:
        raise ValueError("Duration must be between 1 and 1800 seconds")
    output.mkdir(parents=True, exist_ok=True)
    proc = psutil.Process()
    max_rss = 220 * 2**20
    min_available = 128 * 2**20
    result = {"requested_seconds": seconds, "status": "INCOMPLETE", "samples": 0}
    started = time.monotonic()
    columns = [
        "elapsed_s", "scenario", "offered_packets", "processed_batch", "queue_before",
        "queue_after", "queue_drops", "extract_ms", "detector_ms", "guardian_ms",
        "mitigation_ms", "database_ms", "wall_ms", "process_cpu_seconds", "process_rss_mib",
        "vm_cpu_percent", "vm_available_mib", "database_bytes", "guardian_state",
    ]
    try:
        with tempfile.TemporaryDirectory(prefix="netaegis-soak-") as temp:
            cfg = settings_for(Path(temp))
            runtime = NetAegisRuntime(cfg)
            timers: dict[str, float] = {}

            def measure(owner, name, key):
                operation = getattr(owner, name)

                def wrapped(*args, **kwargs):
                    start = time.perf_counter_ns()
                    try:
                        return operation(*args, **kwargs)
                    finally:
                        timers[key] = (time.perf_counter_ns() - start) / 1e6

                setattr(owner, name, wrapped)

            measure(runtime.analyzer.feature_extractor, "extract", "extract_ms")
            measure(runtime.guardian, "evaluate_workload", "guardian_ms")
            measure(runtime, "_persist_cycle", "database_ms")
            with (output / "stability_samples.csv").open("w", newline="") as handle:
                writer = csv.DictWriter(handle, columns)
                writer.writeheader()
                while (elapsed := time.monotonic() - started) < seconds:
                    stats = proc.memory_info()
                    available = psutil.virtual_memory().available
                    if stats.rss > max_rss or available < min_available:
                        result.update(status="LIMIT_REACHED", reason="RSS or available memory limit")
                        break
                    cycle = result["samples"]
                    scenario = ("normal", "normal", "syn_flood", "udp_flood", "distributed")[cycle // 10 % 5]
                    packets = generate_scenario_packets(scenario, intensity=2)
                    for packet in packets:
                        runtime.sniffer.enqueue_packet(packet)
                    before = runtime.sniffer.get_stats()
                    batch = runtime.sniffer.drain_packets(max_items=runtime.sniffer.packet_queue.maxsize)
                    t0 = time.perf_counter_ns()
                    snapshot = runtime.process_packets(batch)
                    wall = (time.perf_counter_ns() - t0) / 1e6
                    after = runtime.sniffer.get_stats()
                    cpu = proc.cpu_times()
                    writer.writerow({
                        "elapsed_s": round(elapsed, 3), "scenario": scenario, "offered_packets": len(packets),
                        "processed_batch": len(batch), "queue_before": before["queue_size"],
                        "queue_after": after["queue_size"], "queue_drops": after["dropped_packets"],
                        "detector_ms": snapshot["detection_latency_ms"], "mitigation_ms": snapshot["mitigation_latency_ms"],
                        "wall_ms": wall, "process_cpu_seconds": cpu.user + cpu.system,
                        "process_rss_mib": stats.rss / 2**20, "vm_cpu_percent": psutil.cpu_percent(),
                        "vm_available_mib": available / 2**20, "database_bytes": cfg.database_path.stat().st_size,
                        "guardian_state": snapshot["guardian"]["guardian_state"], **timers,
                    })
                    handle.flush()
                    result["samples"] += 1
                    time.sleep(max(0, min(seconds - (time.monotonic() - started), 1 - wall / 1000)))
                else:
                    result["status"] = "COMPLETED"
            with closing(sqlite3.connect(cfg.database_path)) as conn:
                result["sqlite_integrity"] = conn.execute("PRAGMA integrity_check").fetchone()[0]
                result["traffic_windows"] = conn.execute("SELECT count(*) FROM traffic_metrics").fetchone()[0]
            result["queue_after_shutdown"] = runtime.sniffer.get_stats()["queue_size"]
            result["live_firewall_used"] = False
            runtime.sniffer.stop()
            runtime.pcap_manager.shutdown()
            close_validation_logs()
        result["temporary_directory_removed"] = not Path(temp).exists()
    finally:
        result["elapsed_seconds"] = round(time.monotonic() - started, 3)
        write_json(output / "stability_summary.json", result)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--seconds", type=int, default=900)
    parser.add_argument("--output", type=Path, default=ARTIFACTS / "experiments")
    args = parser.parse_args()
    run(args.seconds, args.output)
