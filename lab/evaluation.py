"""Run the production pipeline before joining truth, then write reproducible evidence."""

import argparse
from collections import Counter, defaultdict
import csv
import hashlib
import json
from pathlib import Path
import statistics
import tempfile
import time

import psutil

from core_runtime import NetAegisRuntime
from lab.formula_validation import WindowChecks
from lab.ground_truth import recorded_truth
from lab.traffic_orchestrator import backlog_trace, randomized_trace
from validation.common import close_validation_logs, settings_for, write_csv, write_json
from validation.experiment import detection_metrics, percentile


SEEDS = (13427, 20861, 39119, 54083, 74923, 94771)
DEFAULT_OUTPUT = Path("artifacts/randomized_evaluation")
PACKET_COLUMNS = ["run", "window_start", "original_timestamp", "timestamp", "src_ip", "dst_ip", "src_port",
                  "dst_port", "protocol", "packet_size", "tcp_flags", "is_syn", "is_ack", "is_syn_only",
                  "is_udp", "is_icmp", "simulation_mode"]


def json_cell(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True)


def analyze(windows, config, mode, run, *, stage_queue=False):
    """Accept only the sequence of timed observations. Runtime calls receive no truth manifest."""
    runtime = NetAegisRuntime(config)
    formulas = WindowChecks(config)
    process = psutil.Process()
    psutil.cpu_percent(interval=None)
    rows = defaultdict(list)
    example = None
    last_score = -1
    recovery_start = None
    next_staged = 0
    queue = runtime.sniffer.packet_queue
    for index, window in enumerate(windows):
        observations = window.packets
        if stage_queue:
            if index and not observations and windows[index - 1].packets:
                time.sleep(config.guardian_window_seconds + .1)
            while next_staged < len(windows) and queue.qsize() < 1_300:
                for packet in windows[next_staged].packets:
                    queue.put_nowait(packet)
                next_staged += 1
            observations = runtime.sniffer.drain_packets(max_items=len(observations))
        # Fixed work every fourth synthetic window, independent of trace labels.
        workload = None
        work_ms = None
        if mode == "randomized_synthetic" and index % 4 == 0:
            tick = time.perf_counter()
            workload = bytearray(8 * 1024 * 1024)
            workload[:] = b"x" * len(workload)
            hashlib.pbkdf2_hmac("sha256", b"netaegis-lab", b"local-bounded-work", 25_000)
            work_ms = (time.perf_counter() - tick) * 1000
        cpu = time.process_time()
        start = time.perf_counter()
        snapshot = runtime.process_packets(
            observations, reference_time=window.end, persist=False, input_mode=mode, fixed_window=True,
        )
        wall_ms = (time.perf_counter() - start) * 1000
        cpu_ms = (time.process_time() - cpu) * 1000
        rss_mb = process.memory_info().rss / 1024**2
        del workload
        key = {"run": run, "guardian_enabled": config.guardian_enabled, "window_start": window.start}
        current = snapshot["traffic"]
        guardian, threat, mitigation = (snapshot[name] for name in ("guardian", "threat", "mitigation"))
        ewma = runtime.analyzer.anomaly_detector
        baseline = {name: getattr(ewma, name) for name in ("mean_pps", "mean_bps", "variance_pps", "windows_observed")}
        formulas.verify(f"{run}:{int(config.guardian_enabled)}:{window.start}", window.packets, snapshot, baseline)
        rows["feature_windows"].append(key | {"window_end": window.end} |
            {k: json_cell(v) if isinstance(v, (list, dict)) else v for k, v in current.items()} |
            {"ewma_after": json_cell(baseline), "detector_outputs": json_cell(snapshot["detectors"])})
        rows["detection_predictions"].append(key | {
            "window_end": window.end, "classification": threat["attack_type"], "status": threat["status"],
            "predicted_attack": threat["status"] != "NORMAL", "risk": threat["risk_score"],
            "confidence": threat["confidence"], "deduplicated": threat["deduplicated"],
            "source_ip": threat["source_ip"], "distributed": threat["distributed_attack"],
            "detector_ms": snapshot["detection_latency_ms"], "mitigation_decision_ms": snapshot["mitigation_latency_ms"],
            "incident_evidence": json_cell(snapshot["evidence"]),
        })
        rows["resource_measurements"].append(key | {
            "host_cpu_pct": guardian["resources"]["cpu_percent"], "host_mem_pct": guardian["resources"]["memory_percent"],
            "process_rss_mb": rss_mb, "pipeline_cpu_ms": cpu_ms, "pipeline_wall_ms": wall_ms, "bounded_work_ms": work_ms,
            "queue_size": guardian["dai_inputs"]["queue_size"], "evidence_storage_mb": guardian["dai_inputs"]["evidence_storage_mb"],
            "alert_telemetry": json_cell(guardian["alert_telemetry"]), "guardian_event_counts": json_cell(guardian["event_counts"]),
            "dai_inputs": json_cell(guardian["dai_inputs"]), "dai_components": json_cell(guardian["dai_components"]),
            "dai": guardian["dai_score"], "legacy_dai": guardian["defense_amplification_index"],
            "state_driver": guardian["state_driver_dai"], "defense_budget": json_cell(guardian["defense_budget"]),
        })
        state = guardian["guardian_state"]
        previous = snapshot["previous_guardian_state"]
        recovery_time = None
        if previous != state:
            if state == "RECOVERY":
                recovery_start = window.end
            elif previous == "RECOVERY":
                if state == "NORMAL" and recovery_start is not None:
                    recovery_time = window.end - recovery_start
                recovery_start = None
        rows["guardian_transitions"].append(key | {
            "from_state": previous, "to_state": state, "transitioned": previous != state, "reason": guardian["state_reason"],
            "state_driver": guardian["state_driver_dai"], **guardian["recovery"],
            "recovery_reference_seconds": recovery_time,
        })
        rows["mitigation_results"].append(key | {
            "action": mitigation["action"], "mode": mitigation["mode"], "result": mitigation["result"],
            "target": mitigation["target_ip"], "decision_ms": snapshot["mitigation_latency_ms"],
            "enforcement_verified": False, "verified_enforcement_ms": None, "detail": mitigation["detail"],
        })
        if threat["risk_score"] > last_score and config.guardian_enabled:
            example = {"snapshot": snapshot, "sniffer": runtime.sniffer.get_stats(), "window_start": window.start}
            last_score = threat["risk_score"]

    rows["formula_validation"].extend(formulas.rows)
    close_validation_logs()
    return rows, example


def evaluate(traces, config_details, output, mode, *, stage_queue=False):
    # Refuse an existing output to prevent mixing experiments or overwriting evidence.
    output.mkdir(parents=True, exist_ok=False)
    results = defaultdict(list)
    example = None
    with (output / "observed_packets.csv").open("w", newline="") as file, tempfile.TemporaryDirectory(
        prefix="netaegis-blind-"
    ) as temp:
        writer = csv.DictWriter(file, PACKET_COLUMNS)
        writer.writeheader()
        for number, (run, windows, truth) in enumerate(traces):
            for window in windows:
                original = window.original_times or [None] * len(window.packets)
                writer.writerows({"run": run, "window_start": window.start, "original_timestamp": timestamp}
                                 | packet.model_dump() for packet, timestamp in zip(window.packets, original, strict=True))
            for enabled in (True, False) if number % 2 == 0 else (False, True):
                config = settings_for(Path(temp) / f"{number}-{enabled}", guardian_enabled=enabled, simulation_enabled=False)
                rows, snapshot = analyze(windows, config, mode, run, stage_queue=stage_queue)
                for table, entries in rows.items():
                    results[table].extend(entries)
                if example is None and snapshot is not None:
                    example = snapshot
            results["ground_truth"].extend({"run": run} | entry for entry in truth)
    results["service_availability"] = [{"attempts": None, "successes": None, "availability": None,
                                        "status": "UNMEASURED", "basis": "Offline observations"}]
    truth_by_key = {(row["run"], row["window_start"]): row for row in results["ground_truth"]}
    by_run = defaultdict(list)
    joined = []
    for prediction in results["detection_predictions"]:
        actual = truth_by_key[prediction["run"], prediction["window_start"]]
        prediction["truth_scored"] = actual["scored"]
        if actual["scored"]:
            row = prediction | {"ground_truth_attack": actual["attack"], "truth_label": actual["label"],
                                "onset_epoch": actual.get("onset_epoch")}
            joined.append(row)
            by_run[prediction["run"], prediction["guardian_enabled"]].append(row)
    results["scored_windows"] = joined
    for enabled in (True, False):
        for run, data in [("pooled", [row for row in joined if row["guardian_enabled"] == enabled])] + [
            (run, rows) for (run, profile), rows in by_run.items() if profile == enabled
        ]:
            results["confusion_matrix"].append({"run": run, "guardian_enabled": enabled, "unit": "window",
                 **detection_metrics(data)})

    grouped = defaultdict(list)
    results["incident_latency"] = []
    for row in joined:
        if row["ground_truth_attack"] and row.get("onset_epoch") is not None:
            grouped[row["run"], row["guardian_enabled"], row["truth_label"], row["onset_epoch"]].append(row)
    for (run, enabled, label, onset), rows in grouped.items():
        detected = next((row for row in rows if row["predicted_attack"]), None)
        results["incident_latency"].append({
            "run": run, "guardian_enabled": enabled, "truth_label": label, "onset_epoch": onset,
            "detected_in_labeled_windows": detected is not None,
            "onset_to_window_end_s": detected["window_end"] - onset if detected else None,
            "detector_compute_ms": detected["detector_ms"] if detected else None,
            "mitigation_decision_compute_ms": detected["mitigation_decision_ms"] if detected else None,
        })
    for table, rows in results.items():
        write_csv(output / f"{table}.csv", rows, list(dict.fromkeys(key for row in rows for key in row))
                  if rows else ["run", "guardian_enabled", "window_start"])
    if example:
        write_json(output / "dashboard_observation.json", example)
    write_json(output / "experiment_config.json", config_details | {
        "input_mode": mode, "policies": config.thresholds, "firewall_mode": "dry_run",
        "window_size_seconds": config.thresholds["detection"]["window_seconds"],
        "prediction_positive": "SUSPICIOUS or CONFIRMED_ATTACK",
        "trace_clock": "observation timestamps for detection; actual wall time for Guardian and dry-run state",
        "bounded_workload": "8 MiB + 25000 PBKDF2 iterations every fourth synthetic window, independent of truth",
    })
    write_csv(output / "random_seeds.csv", [{"seed": seed} for seed in config_details.get("seeds", ())], ["seed"])
    summarize(output, results, mode, stage_queue)
    return not any(row["status"] != "PASS" for row in results["formula_validation"])


def summarize(output, results, mode, stage_queue):
    formulas = results["formula_validation"]
    failures = [row for row in formulas if row["status"] != "PASS"]
    hits = [x for x in results["incident_latency"] if x["guardian_enabled"] and x["detected_in_labeled_windows"]]
    lines = [
        "# NetAegis blind evaluation", "", f"Input mode is `{mode}`. All mitigation decisions used dry-run.",
        "", "| Guardian | Windows | TP | TN | FP | FN | Accuracy | Precision | Recall | F1 | FPR | FNR |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for row in results["confusion_matrix"]:
        if row["run"] == "pooled":
            values = [f"{row[key]:.4f}" if isinstance(row[key], float) else str(row[key]) if row[key] is not None else "—"
                      for key in ("windows", "tp", "tn", "fp", "fn", "accuracy", "precision", "recall", "f1",
                                  "false_positive_rate", "false_negative_rate")]
            lines.append("| " + " | ".join([str(row["guardian_enabled"]), *values]) + " |")
    lines += ["", f"Per-window formula checks passed {len(formulas) - len(failures):,} of {len(formulas):,}.",
              "The CSV contains independent feature, detector, EWMA, risk, classification, DAI, alert, budget and state checks.",
              "Missing metric denominators are blank in CSV.",
              "", "| Guardian | Window states | Non-monitor decisions | Median wall ms | P95 wall ms | Median process CPU ms | Median RSS MiB |",
              "| --- | --- | ---: | ---: | ---: | ---: | ---: |"]
    for enabled in (True, False):
        resources = [row for row in results["resource_measurements"] if row["guardian_enabled"] == enabled]
        states = Counter(row["to_state"] for row in results["guardian_transitions"] if row["guardian_enabled"] == enabled)
        actions = sum(row["action"] != "MONITOR" for row in results["mitigation_results"] if row["guardian_enabled"] == enabled)
        latency = [row["pipeline_wall_ms"] for row in resources]
        lines.append(f"| {enabled} | {dict(states)} | {actions} | {statistics.median(latency):.3f} | "
                     f"{percentile(latency):.3f} | {statistics.median(row['pipeline_cpu_ms'] for row in resources):.3f} | "
                     f"{statistics.median(row['process_rss_mb'] for row in resources):.2f} |")
    if hits:
        lines += ["", f"Median observed-trace time from declared onset to the first positive window end was "
                  f"{statistics.median(x['onset_to_window_end_s'] for x in hits):.3f} seconds across "
                  f"{len(hits)} detected labeled incidents with Guardian enabled. "
                  "This is bounded by evaluation window cadence. It excludes missed incidents and is distinct from compute latency."]
    lines.extend(["", "## Interpretation", "",
        "The evaluation unit is a complete observation window. Synthetic calibration windows precede scoring and did not tune policy. "
        "Recorded evaluation omits the first and last bins and scores only windows fully covered by independent intervals. "
        "The trace carries the original timestamp text for recorded packets, while normalized production metadata uses floating-point epoch seconds.",
        "", "Both Guardian profiles see the same windows. The disabled profile still measures resources and computes DAI. "
        "The paired runs share an interpreter and execution order alternates by trace. RSS includes trace and evaluator memory. "
        "Host CPU samples and the amount of wall-clock Guardian event history can vary across repetitions.",
        ("The workload run stages actual offline observations in the bounded in-memory queue before draining each batch. "
         "Its quiet period lets wall-clock Guardian events expire." if stage_queue else
         "The offline adapter supplies complete observation batches directly, so its capture queue is empty and live backpressure is outside this comparison."),
        "", "Live capture, verified enforcement latency and legitimate service availability require a separately authorized isolated run. "
        "Recovery times appear only for observed RECOVERY-to-NORMAL transitions. "
        "CIC and CAIDA results require capture provenance and an independent label manifest. Anonymization, capture truncation and mixed-label windows can limit conclusions.",
        "", "See the experiment configuration and individual CSVs for inputs, predictions, transition reasons and raw latency measurements."])
    (output / "FINAL_REAL_WORLD_EVALUATION.md").write_text("\n".join(lines) + "\n")


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    commands = cli.add_subparsers(dest="mode", required=True)
    synthetic = commands.add_parser("synthetic")
    synthetic.add_argument("--seeds", nargs="+", type=int, default=SEEDS)
    synthetic.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    stress = commands.add_parser("stress")
    stress.add_argument("--seed", type=int, default=13427)
    stress.add_argument("--output", type=Path, required=True)
    pcap = commands.add_parser("pcap")
    pcap.add_argument("capture", type=Path)
    pcap.add_argument("--labels", type=Path)
    pcap.add_argument("--provenance", required=True)
    pcap.add_argument("--max-packets", type=int, default=100_000, metavar="1..250000")
    pcap.add_argument("--max-windows", type=int, default=360, metavar="1..720")
    pcap.add_argument("--output", type=Path, required=True)
    args = cli.parse_args()
    config = settings_for(Path("."))
    width = config.thresholds["detection"]["window_seconds"]
    try:
        if args.mode == "synthetic":
            if len(args.seeds) > 12 or len(set(args.seeds)) != len(args.seeds):
                raise ValueError("Supply at most twelve distinct seeds")
            traces = ((str(seed), *randomized_trace(seed, width)) for seed in args.seeds)
            details = {"seeds": list(args.seeds), "warmup_windows": 12}
            mode = "randomized_synthetic"
        elif args.mode == "stress":
            traces = [(str(args.seed), *backlog_trace(args.seed, width))]
            details = {"seeds": [args.seed], "stage_queue": True,
                       "queue_target_pending_packets": 1300, "quiet_seconds": 10.1,
                       "scoring": "Operational workload run. No detection ground truth."}
            mode = "randomized_synthetic"
        else:
            from lab.pcap_ingestion import read_capture

            if not 1 <= args.max_packets <= 250_000 or not 1 <= args.max_windows <= 720:
                raise ValueError("PCAP limits must be 1–250000 records and 1–720 windows")
            windows, counts = read_capture(args.capture, width, args.max_packets, args.max_windows)
            traces = [("pcap", windows, recorded_truth(windows, args.labels))]
            details = {"source": str(args.capture), "provenance": args.provenance, "capture": counts,
                       "label_source": str(args.labels) if args.labels else None,
                       "max_packets": args.max_packets, "max_windows": args.max_windows}
            mode = "offline_pcap"
        return 0 if evaluate(traces, details, args.output, mode, stage_queue=args.mode == "stress") else 1
    except (ValueError, OSError) as error:
        cli.exit(2, f"{error}\n")


if __name__ == "__main__":
    raise SystemExit(main())
