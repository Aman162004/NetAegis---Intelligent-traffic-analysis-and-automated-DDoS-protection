"""Paired, synthetic-only comparison of the production pipeline and Guardian ablations."""
from __future__ import annotations

from collections import Counter, defaultdict
from contextlib import ExitStack
from dataclasses import dataclass
import json
import math
from pathlib import Path
import random
import statistics as stat
import tempfile
import time
from types import SimpleNamespace
from unittest.mock import patch

import psutil

from core_runtime import NetAegisRuntime
from detection.models import PacketMetadata
from validation.common import close_validation_logs, settings_for, write_csv, write_json


@dataclass(frozen=True)
class TrafficCase:
    key: str
    description: str
    attack: bool
    protocol_counts: tuple[int, int, int, int]
    size: int
    sources: int
    syn: bool = False
    handshake: bool = False


CASES = (
    TrafficCase("T01", "Ordinary established TCP", False, (60, 0, 0, 0), 96, 6),
    TrafficCase("T02", "Ordinary UDP monitoring datagrams", False, (0, 60, 0, 0), 96, 4),
    TrafficCase("T03", "Ordinary ICMP diagnostics", False, (0, 0, 24, 0), 84, 2),
    TrafficCase("T04", "Forty complete TCP handshakes", False, (120, 0, 0, 0), 60, 40, handshake=True),
    TrafficCase("T05", "Simulated concentrated incomplete TCP attempts", True, (1100, 0, 0, 0), 80, 1, syn=True),
    TrafficCase("T06", "Synthetic dominant UDP load", True, (0, 1050, 0, 0), 1100, 1),
    TrafficCase("T07", "Synthetic large ICMP rate", True, (0, 0, 600, 0), 1050, 1),
    TrafficCase("T08", "High byte volume in otherwise unsupported IPv4 transport", True, (0, 0, 0, 1700), 1450, 1),
    TrafficCase("T09", "Distributed aggregate load with low per-source rate", True, (0, 1250, 0, 500), 1100, 125),
    TrafficCase("T10", "Co-occurring TCP, UDP, ICMP and aggregate pressure", True, (1200, 1120, 700, 0), 1300, 1, syn=True),
    TrafficCase("T11", "Legitimate low-rate high source diversity", False, (48, 48, 24, 0), 96, 120),
    TrafficCase("subthreshold", "Labeled low-rate incomplete connection wave", True, (33, 0, 0, 50), 60, 1, syn=True),
    TrafficCase("modest_spike", "Labeled aggregate change below the hard volume thresholds", True, (0, 0, 0, 385), 96, 7),
)
WARM = TrafficCase("warmup", "Low-volume multi-protocol background", False, (50, 30, 0, 0), 96, 5)
RECOVER = TrafficCase("cooldown", "Normal low-volume recovery window", False, (32, 15, 0, 0), 80, 5)

MODES = {
    "A_static": "Fixed protocol and volumetric detectors, neutral cold EWMA, conventional mitigation with base budgets",
    "B_statistical": "Adaptive detection, conventional mitigation with base budgets and adaptive Guardian disabled",
    "C_guardian": "Adaptive detection and production Guardian",
    "C_no_budget": "C with adaptive block budget admission bypassed in dry-run only",
    "C_no_alert_pressure": "C with both alert pressure inputs set to zero in the two DAI formulas",
    "C_no_legacy": "C with the legacy five-component score held at zero",
    "C_no_recovery_hysteresis": "C with one recovery stability window",
    "C_no_six_component_dai": "C with the six-component score zeroed for decision, retaining the legacy score",
}


def safe_packet_batch(case: TrafficCase, instant: float, seed: int) -> list[PacketMetadata]:
    """Build metadata for documentation addresses using a stable, independent trace generator."""
    shift = seed % 11
    packets = []
    for protocol, count in zip(("TCP", "UDP", "ICMP", "OTHER"), case.protocol_counts, strict=True):
        for i in range(count):
            flow = i // 3 if case.handshake else i
            flags = ("S", "SA", "A")[i % 3] if case.handshake else "S" if case.syn else "A"
            src = f"192.0.2.{10 + (flow + shift) % case.sources}"
            dst = "198.51.100.10"
            src_port = 30000 + flow % 400 if protocol in ("TCP", "UDP") else None
            dst_port = 8080 if src_port is not None else None
            if case.handshake and flags == "SA":
                src, dst = dst, src
                src_port, dst_port = dst_port, src_port
            packets.append(PacketMetadata(
                timestamp=instant - 0.5 + i / max(count, 1) * .49,
                src_ip=src, dst_ip=dst, src_port=src_port, dst_port=dst_port,
                protocol=protocol, packet_size=case.size + (i + shift) % 13,
                tcp_flags=flags if protocol == "TCP" else "",
                is_syn=protocol == "TCP" and "S" in flags, is_ack=protocol == "TCP" and "A" in flags,
                is_syn_only=protocol == "TCP" and flags == "S", is_udp=protocol == "UDP",
                is_icmp=protocol == "ICMP", simulation_mode=True,
            ))
    return sorted(packets, key=lambda packet: packet.timestamp)


def percentile(samples, proportion=.95):
    values = sorted(samples)
    return values[max(0, math.ceil(proportion * len(values)) - 1)] if values else None


def division(numerator, denominator):
    return numerator / denominator if denominator else None


def detection_metrics(rows: list[dict]) -> dict:
    counts = Counter((bool(row["ground_truth_attack"]), bool(row["predicted_attack"])) for row in rows)
    tp, tn, fp, fn = (counts[key] for key in ((True, True), (False, False), (False, True), (True, False)))
    return {
        "windows": len(rows), "tp": tp, "tn": tn, "fp": fp, "fn": fn,
        "accuracy": division(tp + tn, tp + tn + fp + fn),
        "precision": division(tp, tp + fp), "recall": division(tp, tp + fn),
        "f1": division(2 * tp, 2 * tp + fp + fn),
        "false_positive_rate": division(fp, fp + tn), "false_negative_rate": division(fn, fn + tp),
        "specificity": division(tn, tn + fp),
    }


def tune(runtime: NetAegisRuntime, profile: str):
    guardian = runtime.guardian
    if profile == "A_static":
        analyze = runtime.analyzer.analyze_features
        runtime.analyzer.analyze_features = lambda features, update_baseline=True: analyze(features, update_baseline=False)
    if profile == "C_no_budget":
        operate = runtime.mitigation.evaluate_and_mitigate

        def mitigation(threat, status, **kwargs):
            return operate(threat, status, allow_block=lambda: status["defense_budget"]["allow_auto_ban"])

        runtime.mitigation.evaluate_and_mitigate = mitigation
    if profile == "C_no_alert_pressure":
        calculate = guardian.dai_calculator.calculate
        guardian.dai_calculator.calculate = lambda **values: calculate(**(values | {"alert_rate": 0.0}))
        legacy = guardian.compute_dai
        guardian.compute_dai = lambda alert, *others: legacy(0.0, *others)
    if profile == "C_no_legacy":
        guardian.compute_dai = lambda *args: 0.0
    if profile == "C_no_recovery_hysteresis":
        guardian.state_machine.recovery.stable_windows_required = 1
    if profile == "C_no_six_component_dai":
        calculate = guardian.dai_calculator.calculate
        guardian.dai_calculator.calculate = lambda **values: calculate(**values) | {"dai_score": 0.0}


def build_trace(seed: int):
    principal = list(CASES)
    random.Random(seed).shuffle(principal)
    # Same order and packet objects for every configuration within a paired repetition.
    schedule = [(WARM, False, "warmup")] * 10 + [(case, False, "principal") for case in principal]
    mixed = next(case for case in CASES if case.key == "T10")
    schedule += [(mixed, True, "pressure")] * 6 + [(RECOVER, False, "cooldown")] * 5
    return [(case, pressure, phase, 1_730_000_000.0 + i * 10,
             safe_packet_batch(case, 1_730_000_000.0 + i * 10, seed + i) )
            for i, (case, pressure, phase) in enumerate(schedule)]


def measure_profile(profile, repetition, seed, trace, directory):
    runtime = NetAegisRuntime(settings_for(directory, guardian_enabled=profile[0] == "C"))
    tune(runtime, profile)
    process = psutil.Process()
    classify = runtime.analyzer.threat_classifier.classify
    rows, transitions = [], []
    previous = "NORMAL"
    clock = 0.0
    runtime.analyzer.threat_classifier.classify = lambda features, results: classify(features, results, now_ts=clock)
    with ExitStack() as stack:
        # Production modules import time via different interfaces. Override their local names only.
        for module in ("defense_guardian.guardian_engine", "defense_guardian.alert_pressure", "defense_guardian.defense_budget"):
            stack.enter_context(patch(module + ".time", lambda: clock))
        stack.enter_context(patch("mitigation.mitigation_engine.time", SimpleNamespace(time=lambda: clock)))
        for index, (case, pressure, phase, instant, offered) in enumerate(trace):
            clock = instant
            before_drops = runtime.sniffer.get_stats()["dropped_packets"]
            for packet in offered:
                runtime.sniffer.enqueue_packet(packet)
            occupied = runtime.sniffer.packet_queue.qsize()
            batch = runtime.sniffer.drain_packets(max_items=runtime.sniffer.packet_queue.maxsize)
            resources = {"cpu_percent": 90 if pressure else 13, "memory_percent": 87 if pressure else 31,
                         "disk_percent": 45, "pcap_storage_mb": 420 if pressure else 0}
            workload = {"alert_rate": 12 if pressure else .25, "queue_size": 960 if pressure else 10,
                        "firewall_rate": 2.3 if pressure else 0, "evidence_storage_mb": resources["pcap_storage_mb"]}
            cpu_start = time.process_time_ns()
            wall_start = time.perf_counter_ns()
            snapshot = runtime.process_packets(batch, resources, workload, reference_time=instant)
            elapsed = (time.perf_counter_ns() - wall_start) / 1e6
            cpu_ms = (time.process_time_ns() - cpu_start) / 1e6
            current = snapshot["guardian"]["guardian_state"]
            if current != previous:
                transitions.append({"profile": profile, "repetition": repetition, "trace_second": index * 10,
                                    "phase": phase, "case": case.key, "from_state": previous, "to_state": current,
                                    "dai": snapshot["guardian"]["dai_score"], "driver": snapshot["guardian"]["state_driver_dai"]})
            previous = current
            rows.append({
                "profile": profile, "repetition": repetition, "seed": seed, "window": index,
                "trace_second": index * 10, "window_seconds": 10, "phase": phase, "case": case.key,
                "ground_truth_attack": int(case.attack), "predicted_attack": int(snapshot["threat"]["status"] != "NORMAL"),
                "classification": snapshot["threat"]["attack_type"], "status": snapshot["threat"]["status"],
                "risk": snapshot["threat"]["risk_score"], "confidence_signal": snapshot["threat"]["confidence"],
                "expected_packets": len(offered), "packets": snapshot["traffic"]["total_packets"],
                "expected_pps": len(offered) / 10, "pps": snapshot["traffic"]["pps"],
                "bytes_per_second": snapshot["traffic"]["bps"], "entropy_bits": snapshot["traffic"]["source_entropy"],
                "unique_sources": snapshot["traffic"]["unique_src_ips"], "synthetic_pressure": int(pressure),
                "offered_queue_depth": occupied, "provided_guardian_queue_proxy": workload["queue_size"],
                "queue_drops": runtime.sniffer.get_stats()["dropped_packets"] - before_drops,
                "guardian_state": current, "dai": snapshot["guardian"]["dai_score"],
                "legacy_dai": snapshot["guardian"]["defense_amplification_index"],
                "action": snapshot["mitigation"]["action"], "action_result": snapshot["mitigation"]["result"],
                "duplicate_alert": int(snapshot["threat"]["deduplicated"]),
                "full_evidence_record": int(snapshot["evidence"].get("evidence_collection_status") == "COLLECTED"),
                "detection_processing_ms": snapshot["detection_latency_ms"],
                "mitigation_decision_processing_ms": snapshot["mitigation_latency_ms"],
                "wall_ms_including_persistence": elapsed, "cpu_ms": cpu_ms, "rss_mib": process.memory_info().rss / 2**20,
                "allowed_pcap_policy": int(snapshot["guardian"]["defense_budget"]["allow_pcap_capture"]),
                "allowed_dashboard_hz": snapshot["guardian"]["policy"]["websocket_hz"],
            })
    close_validation_logs()
    return rows, transitions


def describe(samples):
    values = list(samples)
    return {"mean": stat.mean(values), "median": stat.median(values), "sd": stat.stdev(values) if len(values) > 1 else 0,
            "p95": percentile(values)} if values else {"mean": None, "median": None, "sd": None, "p95": None}


def bootstrap_difference(sample, seed=47219):
    randomizer = random.Random(seed)
    estimates = sorted(stat.mean(randomizer.choices(sample, k=len(sample))) for _ in range(2000))
    return estimates[49], estimates[1949]


def run(output: Path, repetitions: int = 10) -> dict:
    if not 2 <= repetitions <= 30:
        raise ValueError("Paired repetitions must be between 2 and 30")
    raw, changes = [], []
    for repetition in range(repetitions):
        seed = 20261202 + repetition
        trace = build_trace(seed)
        order = list(MODES)
        random.Random(seed ^ 879).shuffle(order)
        for profile in order:
            with tempfile.TemporaryDirectory(prefix="netaegis-paired-") as base:
                rows, transitions = measure_profile(profile, repetition, seed, trace, Path(base))
            raw.extend(rows)
            changes.extend(transitions)
    for row in raw:
        if row["expected_packets"] != row["packets"] or row["expected_pps"] != row["pps"]:
            raise AssertionError(f"Window input mismatch: {row['profile']} {row['case']}")
    raw.sort(key=lambda row: (row["profile"], row["repetition"], row["window"]))
    changes.sort(key=lambda row: (row["profile"], row["repetition"], row["trace_second"]))
    write_csv(output / "raw_results.csv", raw)
    write_csv(output / "guardian_transitions.csv", changes)
    resource_fields = ["profile", "repetition", "window", "phase", "case", "cpu_ms", "rss_mib",
                       "offered_queue_depth", "queue_drops", "provided_guardian_queue_proxy"]
    write_csv(output / "resource_usage.csv", [{key: row[key] for key in resource_fields} for row in raw])
    aggregate, detection, by_repetition = [], [], {}
    for profile in MODES:
        evaluated = [row for row in raw if row["profile"] == profile and row["phase"] != "warmup"]
        principal = [row for row in evaluated if row["phase"] == "principal"]
        detection.append({"profile": profile, "cohort": "principal", **detection_metrics(principal)})
        for case in CASES:
            detection.append({"profile": profile, "cohort": case.key, **detection_metrics([row for row in principal if row["case"] == case.key])})
        for rep in range(repetitions):
            rows = [row for row in evaluated if row["repetition"] == rep]
            onset = min(row["trace_second"] for row in rows if row["phase"] == "cooldown")
            cooldown_states = [row for row in rows if row["phase"] == "cooldown"]
            last_pressure = [row for row in rows if row["phase"] == "pressure"][-1]
            recovered = next((row["trace_second"] - onset for row in cooldown_states if row["guardian_state"] == "NORMAL"), None)
            recovery_seconds = recovered if last_pressure["guardian_state"] != "NORMAL" else None
            by_repetition[profile, rep] = {
                "accuracy": detection_metrics([row for row in rows if row["phase"] == "principal"])["accuracy"],
                "cpu_ms": sum(row["cpu_ms"] for row in rows),
                "rss_mib": stat.median(row["rss_mib"] for row in rows),
                "full_evidence_records": sum(row["full_evidence_record"] for row in rows),
                "blocks": sum(row["action"] in ("TEMPORARY_BLOCK", "EXTEND_BLOCK") for row in rows),
                "rate_limit_decisions": sum(row["action"] == "RATE_LIMIT" for row in rows),
                "duplicate_alerts": sum(row["duplicate_alert"] for row in rows),
                "decision_ms": stat.median(row["mitigation_decision_processing_ms"] for row in rows),
                "wall_ms": stat.median(row["wall_ms_including_persistence"] for row in rows),
                "recovery_trace_seconds": recovery_seconds,
            }
        for metric in next(iter(by_repetition.values())):
            samples = [by_repetition[profile, rep][metric] for rep in range(repetitions)]
            samples = [value for value in samples if value is not None]
            aggregate.append({"profile": profile, "metric": metric, "observations": len(samples), **describe(samples)})
    comparison = []
    ablation = []
    for profile in MODES:
        if profile == "C_guardian":
            continue
        for metric in next(iter(by_repetition.values())):
            deltas = []
            for repetition in range(repetitions):
                full = by_repetition["C_guardian", repetition][metric]
                baseline = by_repetition[profile, repetition][metric]
                if full is not None and baseline is not None:
                    deltas.append(full - baseline)
            low, high = bootstrap_difference(deltas) if len(deltas) >= 5 else (None, None)
            row = {"reference": profile, "candidate": "C_guardian", "metric": metric, "pairs": len(deltas),
                   "mean_candidate_minus_reference": stat.mean(deltas) if deltas else None, "bootstrap_95_low": low, "bootstrap_95_high": high}
            (ablation if profile.startswith("C_") else comparison).append(row)
    write_csv(output / "detection_metrics.csv", detection)
    write_csv(output / "aggregate_results.csv", aggregate)
    write_csv(output / "comparison_results.csv", comparison)
    write_csv(output / "ablation_results.csv", ablation)
    write_json(output / "experiment_config.json", {
        "profiles": MODES, "repetitions": repetitions, "seed_start": 20261202,
        "unit": "one nonoverlapping 10-second synthetic observation window",
        "labels": "defined by scenario design before production analysis; warmup excluded from metrics",
        "paired_method": "same trace per repetition, randomized profile order, paired percentile bootstrap of repetition differences",
        "ablation_note": "single-component software variations applied only to run-local runtime instances",
        "performance_scope": "one Python process, process CPU time and RSS, SQLite writes enabled, wall execution not real-time",
        "unmeasured": ["onset-to-alert latency within a real flow", "end-to-end request availability under attack", "application kernel enforcement latency"],
        "cases": [case.__dict__ for case in CASES],
    })
    return {"raw_windows": len(raw), "detection": [row for row in detection if row["cohort"] == "principal"],
            "comparison": comparison}
