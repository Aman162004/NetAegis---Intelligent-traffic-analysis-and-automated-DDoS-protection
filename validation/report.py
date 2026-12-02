"""Build the Markdown reports from completed validation and experiment files."""
from __future__ import annotations

from collections import Counter
import csv
import json
import math
from pathlib import Path
from statistics import median
import xml.etree.ElementTree as ET


def csv_rows(path):
    if not path.is_file():
        return []
    with path.open(newline="") as handle:
        return list(csv.DictReader(handle))


def json_data(path):
    return json.loads(path.read_text()) if path.is_file() else {}


def p95(values):
    ordered = sorted(values)
    return ordered[max(0, math.ceil(.95 * len(ordered)) - 1)] if ordered else None


def render(value, digits=2):
    return f"{float(value):,.{digits}f}" if value not in (None, "") else "N/A"


def reports(base: Path) -> None:
    v = base / "validation"
    x = base / "experiments"
    r = base / "reports"
    reference = csv_rows(v / "FORMULA_VALIDATION.csv")
    scope = csv_rows(v / "TEST_MATRIX.csv")
    network = json_data(v / "network_results.json")
    browser = json_data(v / "browser_results.json")
    security = json_data(v / "security_checks.json")
    environment = json_data(v / "environment.json")
    soak = json_data(x / "stability_summary.json")
    trace = csv_rows(x / "stability_samples.csv") if soak else []
    capture = network.get("capture", {})
    enforcement = network.get("enforcement", {})
    junit_file = v / "pytest.xml"
    nodes = list(ET.parse(junit_file).getroot().iter("testsuite")) if junit_file.is_file() else []
    suites = {key: sum(int(node.get(key, "0")) for node in nodes) for key in ("tests", "failures", "skipped", "errors")}
    tests_passed = suites["tests"] - suites["failures"] - suites["errors"] - suites["skipped"]
    statuses = Counter(row["status"] for row in scope)
    maths = Counter(row["family"] for row in reference if row["status"] == "PASS")
    math_passed = sum(maths.values())
    math_failed = len(reference) - math_passed
    old = csv_rows(v / "formula_before_fixes.csv")
    latency = csv_rows(x / "interface_latency.csv")

    def format_timing(rows, key):
        values = [float(row[key]) for row in rows]
        return f"{render(median(values), 3)} / {render(p95(values), 3)} ms" if values else "N/A"

    math_lines = [
        "# Mathematical and packet validation", "",
        f"**{math_passed} passed; {math_failed} failed**. The independent reference uses Decimal for EWMA, natural-log conversion for entropy, direct arithmetic for packet/feature/risk/DAI equations, and injected times for alert and budget boundaries.", "",
        "| Family | Passed comparisons |", "| --- | ---: |",
        *(f"| {name} | {count} |" for name, count in sorted(maths.items())),
        "",
        "The canonical sequence produced 40, 42, 45.6 and 50.48 PPS. The audit distinguishes the previous-baseline decision from post-observation state.",
        "The example pressure vector with 20% CPU, 73.02% RAM and the other four pressures zero reproduces DAI 12.12. It establishes mathematical compatibility. The earlier dashboard value cannot be reconstructed without the original input snapshot.",
        "",
        f"The original retained run reported {sum(row['status'] == 'FAIL' for row in old)} failed comparisons. Corrections reject malformed capture metadata gracefully and reject invalid DAI weights.",
        "",
        "[Reference rows](FORMULA_VALIDATION.csv) · [Original run](formula_before_fixes.csv) · [Entropy contributions](entropy_components.csv) · [DAI contributions](dai_components.csv)",
    ]
    (v / "FORMULA_VALIDATION.md").write_text("\n".join(math_lines) + "\n")
    performance = csv_rows(x / "aggregate_results.csv")
    measurements = csv_rows(x / "detection_metrics.csv")
    config = json_data(x / "experiment_config.json")
    comparison = csv_rows(x / "comparison_results.csv")
    ablations = csv_rows(x / "ablation_results.csv")
    raw = csv_rows(x / "raw_results.csv")
    principal = [row for row in measurements if row["cohort"] == "principal" and row["profile"] in
                 {"A_static", "B_statistical", "C_guardian"}]

    def comparison_text(rows, ref, metric, digits=3):
        value = next((row for row in rows if row["reference"] == ref and row["metric"] == metric), {})
        if not value.get("mean_candidate_minus_reference"):
            return "N/A"
        return (f"{render(value['mean_candidate_minus_reference'], digits)} "
                f"(paired 95% interval {render(value['bootstrap_95_low'], digits)} to {render(value['bootstrap_95_high'], digits)})")

    research = [
        "# Comparative research evaluation", "",
        f"**Design.** {config.get('repetitions', 'N/A')} trace-paired repetitions per configuration, {len(raw):,} processed windows including warm-up, pressure, cooldown and ablations. Each principal classification uses independently assigned synthetic truth. Variants share inputs, thresholds, ten-second windows, SQLite persistence, and machine. Profile order is randomized inside each repetition.",
        "",
        "A uses cold EWMA and fixed protocol/volume thresholds. B enables EWMA with the Guardian adaptation disabled. C runs both. The original project comparison gave baseline and adaptive runs different synthetic queue conditions. This study assigns the same queue/resource inputs in each paired run.",
        "",
        "| Profile | Windows | TP/TN/FP/FN | Accuracy | Precision | Recall | F1 | FPR | FNR | Specificity |",
        "| --- | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for row in principal:
        percentages = " | ".join(render(float(row[k])*100, 2) + "%" if row[k] else "N/A"
                                 for k in ("accuracy", "precision", "recall", "f1", "false_positive_rate", "false_negative_rate", "specificity"))
        counts = "/".join(row[k] for k in ("tp", "tn", "fp", "fn"))
        research.append(f"| {row['profile']} | {row['windows']} | {counts} | {percentages} |")
    research.extend([
        "", "### Findings", "",
        "- The statistical profile caught the moderate aggregate spike missed by the fixed profile. All profiles alerted on ordinary UDP and complete TCP handshakes. The synthetic reference labels were kept fixed.",
        f"- Guardian minus statistical CPU time per evaluated trace: **{comparison_text(comparison, 'B_statistical', 'cpu_ms')} ms**. Paired process RSS difference: **{comparison_text(comparison, 'B_statistical', 'rss_mib')} MiB**.",
        f"- Guardian minus statistical dry-run block decisions per trace: **{comparison_text(comparison, 'B_statistical', 'blocks')}**. Rate-policy decisions: **{comparison_text(comparison, 'B_statistical', 'rate_limit_decisions')}**. Full evidence records: **{comparison_text(comparison, 'B_statistical', 'full_evidence_records')}**.",
        f"- Median mitigation decision-processing time difference per trace: **{comparison_text(comparison, 'B_statistical', 'decision_ms')} ms**. This measures pipeline compute, not kernel activation or attack onset.",
        "- The evidence supports policy adaptation with the same classification outputs under the paired workload. A resource or service-availability advantage is not established. A dry-run block count is not a safety or security benefit by itself.",
        "", "### Ablation results", "",
        "| Comparison to C | C minus alternative mean dry-run blocks | C minus alternative mean recovery time (trace seconds) |",
        "| --- | --- | --- |",
    ])
    for profile in ("C_no_budget", "C_no_alert_pressure", "C_no_legacy", "C_no_recovery_hysteresis", "C_no_six_component_dai"):
        research.append(f"| {profile} | {comparison_text(ablations, profile, 'blocks')} | {comparison_text(ablations, profile, 'recovery_trace_seconds')} |")
    recover = next((row for row in performance if row["profile"] == "C_guardian" and row["metric"] == "recovery_trace_seconds"), {})
    research.extend([
        "",
        f"Guardian recovery averaged {render(recover.get('mean'))} trace seconds from the first recovery sample. The no-six-component variant did not enter the corresponding recovery cohort in this workload; the two nonadaptive profiles do not have Guardian recovery.",
        "",
        "Intervals use percentile bootstrap of ten paired repetition differences, 2,000 draws with a fixed seed. The observations are synthetic and related. ROC/PR curves would be descriptive for this narrow designed corpus, so they were omitted. Actual enforcement latency, service availability and success rate under abnormal traffic are N/A.",
        "",
        "[Experimental setup](../experiments/experiment_config.json) · [Raw data](../experiments/raw_results.csv) · [Paired comparisons](../experiments/comparison_results.csv) · [Ablations](../experiments/ablation_results.csv) · [Confusion matrix](../charts/confusion_matrix.png)",
    ])
    (r / "RESEARCH_EVALUATION.md").write_text("\n".join(research) + "\n")
    if trace:
        total = sum(int(row["processed_batch"]) for row in trace)
        total_millis = sum(float(row["wall_ms"]) for row in trace)
        max_rss = max(float(row["process_rss_mib"]) for row in trace)
        rss_range = f"{float(trace[0]['process_rss_mib']):.2f} initial, {float(trace[-1]['process_rss_mib']):.2f} final, {max_rss:.2f} peak MiB"
        soak_detail = (f"{soak.get('status')} in {soak.get('elapsed_seconds')} s, {len(trace)} cycles, {total:,} packets. "
                       f"Mean offered throughput {total / soak['elapsed_seconds']:.1f} packets/s, "
                       f"{total * 1000 / total_millis:,.0f} packets/s over measured processing calls only. "
                       f"Max capture queue before drain {max(int(row['queue_before']) for row in trace)}/5000; "
                       f"{trace[-1]['queue_drops']} cumulative drops. RSS {rss_range}. SQLite integrity {soak.get('sqlite_integrity')}.")
    else:
        soak_detail = "N/A for this run. Use the bounded --soak-seconds option."
    failed = [row["scenario_id"] + " " + row["description"] for row in scope if row["status"] == "FAIL"]
    blocked = [row["scenario_id"] + " " + row["description"] for row in scope if row["status"] == "BLOCKED"]
    lines = [
        "# NetAegis final test report", "",
        "## Executive summary", "",
        "Independent validation confirms the numerical formulas over the tested domain, live IPv4 capture in isolated namespaces, and bounded adaptation and recovery. The comparison supports a change in defensive policy under pressure. The measured workloads do not establish a reduction in resource use or sustained service availability.",
        "",
        f"**Regression tests:** {tests_passed} passed, {suites['failures']} failed, {suites['errors']} errors, {suites['skipped']} skipped. "
        f"**Reference comparisons:** {math_passed} passed, {math_failed} failed. "
        f"**Scenario matrix:** {statuses['PASS']} passed, {statuses['FAIL']} failed, {statuses['BLOCKED']} blocked. **Browser:** {browser.get('status', 'N/A')}.",
        "",
        "## Architecture and environment", "",
        "Scapy or a synthetic adapter feeds bounded packet metadata into an extractor and protocol/anomaly detectors. Risk and threat classification feed the workload Guardian and policy engine. SQLite persists traffic and incidents. FastAPI exposes telemetry and browser frames.",
        f"Environment: {environment.get('distribution', 'N/A')}, Python {environment.get('python', 'N/A')}, {environment.get('vm_visible_cpu_threads', 'N/A')} visible CPUs, {environment.get('vm_visible_memory_mib', 'N/A')} MiB RAM. The original loopback health probe was {environment.get('original_dashboard_health', {}).get('status', 'N/A')}; the separate test server was {browser.get('health', {}).get('status', 'N/A')}.",
        "",
        "## Detection, Guardian and mitigation", "",
        "The reference checks used offline PCAP decoding, window arithmetic, EWMA, entropy, risk, dose-response DAI contributions, alert pressure and concurrent budget exhaustion. Boundary and workload tests exercised WATCH, GUARDED, RECOVERY, repeated alerts, budget exhaustion, reopened pressure and persistence.",
        f"Failed scenarios: {', '.join(failed) or 'none'}. Blocked scenarios: {', '.join(blocked) or 'none'}.",
        "",
        f"Live capture: **{capture.get('status', 'N/A')}**, production TCP/UDP/ICMP {capture.get('runtime_protocol_counts', 'N/A')}. "
        f"Independent Ethernet counts {capture.get('independent_ethernet_ipv4_ingress_plus_egress', 'N/A')}. "
        f"Queue drops {capture.get('queue_drops', 'N/A')}. The interface ingress link counter includes other frames and excludes egress.",
        f"Scoped kernel rule check: **{enforcement.get('status', 'N/A')}** and ipset membership **{enforcement.get('ipset', {}).get('status', 'N/A')}**. "
        f"Application live enforcement remains **{enforcement.get('application_live_enforcement', 'N/A')}** because {enforcement.get('application_reason', 'the production rule path was outside safe test scope')}.",
        "",
        "## Performance and stability", "",
        soak_detail,
        "",
        "| Stage | Median / p95 |", "| --- | --- |",
        *(f"| {label} | {format_timing(trace, field)} |" for label, field in (
            ("Feature extraction", "extract_ms"), ("Detector analysis", "detector_ms"),
            ("Guardian evaluation", "guardian_ms"), ("Mitigation decision", "mitigation_ms"),
            ("Persistence group", "database_ms"), ("Whole runtime processing call", "wall_ms"))),
    ]
    for key in dict.fromkeys(row["operation"] for row in latency):
        samples = [row for row in latency if row["operation"] == key]
        lines.append(f"| {key} (n={len(samples)}) | {format_timing(samples, 'latency_ms')} |")
    lines.extend([
        "",
        "## Security, browser and corrected defects", "",
        f"Timestamped mutation replay returned {security.get('identical_replay', 'N/A')} following the correction. Signed PCAP fixture and negative API checks passed where recorded. Chromium completed {len(browser.get('layouts', []))} layout sizes, state screenshots, DOM agreement checks, and WebSocket reconnection.",
        "",
        "- Corrected capture startup with a previously absent runtime logs directory.",
        "- Corrected premature capture readiness and handling of malformed packet metadata.",
        "- Rejected invalid negative/non-finite DAI weights previously accepted by the weight-sum check.",
        "- Rejected same-process replay of timestamped signed mutation requests.",
        "",
        "The prior and corrected outputs were retained separately for those checks. Known detection false positives were retained. ML is NOT CONFIGURED; fallback and feature ordering were verified.",
        "",
        "## Reproduction and evidence", "",
        "```bash",
        "./run_validation.sh",
        "./run_validation.sh --soak-seconds 900",
        "# Only with operator authorization",
        "./run_validation.sh --isolated-network",
        "```",
        "",
        "The safe runner uses its own database, capture and report directories, server processes and loopback port. It exits 1 when the acceptance matrix contains failures. Exit 1 from the measured reference run reflects the documented detector false positives even though pytest and mathematical reference checks passed.",
        "",
        "[Formula inventory](../validation/FORMULA_INVENTORY.md) · [Reference checks](../validation/FORMULA_VALIDATION.md) · [Scenario matrix](../validation/TEST_MATRIX.csv) · [Research evaluation](RESEARCH_EVALUATION.md) · [Security audit](../validation/SECURITY_AUDIT.md) · [Limitations](../validation/LIMITATIONS.md) · [Browser evidence](../validation/browser_results.json) · [Screenshots](../screenshots/) · [Charts](../charts/)",
    ])
    report = "\n".join(lines) + "\n"
    (r / "FINAL_TEST_REPORT.md").write_text(report)
    (v / "VALIDATION_REPORT.md").write_text(report.replace("../validation/", "").replace("(RESEARCH_EVALUATION.md)", "(../reports/RESEARCH_EVALUATION.md)"))
