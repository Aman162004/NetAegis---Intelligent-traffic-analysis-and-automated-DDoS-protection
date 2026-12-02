"""Independent numeric oracles and deterministic capture fixtures."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from collections import Counter
from decimal import Decimal, localcontext
import json
import math
from pathlib import Path
from unittest.mock import patch
from time import perf_counter


from defense_guardian.alert_pressure import AlertPressure
from defense_guardian.dai_calculator import DAICalculator
from defense_guardian.defense_amplification import calculate_dai as legacy_dai
from defense_guardian.defense_budget import DefenseBudget
from defense_guardian.defense_state import DefenseStateMachine
from detection.anomaly_detector import StatisticalAnomalyDetector
from detection.feature_extractor import FeatureExtractor
from detection.models import DetectorResult
from detection.packet_sniffer import PacketSniffer
from detection.risk_scorer import RiskScorer
from detection.source_diversity import SourceDiversityAnalyzer
from detection.threat_classifier import ThreatClassifier
from ml.feature_pipeline import FEATURE_NAMES, extract_feature_vector
from ml.inference_engine import MLInferenceEngine
from ml.model_loader import ModelLoader
from validation.common import settings_for, write_csv, write_json


class Checks:
    def __init__(self) -> None:
        self.rows: list[dict] = []
        self.timings: dict[str, float] = {}

    def add(self, family, case, metric, expected, actual, *, tolerance=0, inputs=None, unit=""):
        numeric = type(expected) in (int, float) and type(actual) in (int, float)
        difference = abs(actual - expected) if numeric else None
        passed = difference <= tolerance if numeric else actual == expected
        self.rows.append({
            "family": family, "case": case, "metric": metric, "unit": unit,
            "inputs": json.dumps(inputs, sort_keys=True) if inputs is not None else "",
            "expected": expected, "actual": actual, "difference": difference,
            "tolerance": tolerance, "status": "PASS" if passed else "FAIL",
        })

    def raised(self, family, case, error_type, operation):
        try:
            operation()
        except Exception as error:
            actual = type(error).__name__
        else:
            actual = "accepted"
        self.add(family, case, "exception", error_type, actual)


def packet_checks(check: Checks, directory: Path) -> None:
    from scapy.all import Ether, ICMP, IP, IPv6, TCP, UDP, Raw, rdpcap, wrpcap

    origin, target = "192.0.2.10", "198.51.100.10"
    base = lambda: Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src=origin, dst=target)
    fixtures = [(flags, base() / TCP(sport=5555, dport=8080, flags=flags), "TCP") for flags in ("S", "SA", "A", "FA", "R")]
    fixtures.extend([
        ("snmp_transport", base() / UDP(sport=40200, dport=161) / Raw(b"fixture"), "UDP"),
        ("echo_request", base() / ICMP(type=8, code=0), "ICMP"),
        ("echo_reply", base() / ICMP(type=0, code=0), "ICMP"),
        ("destination_unreachable", base() / ICMP(type=3, code=3), "ICMP"),
        ("other_ipv4", base() / Raw(b"fixture"), "OTHER"),
        ("ipv6", Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IPv6(src="2001:db8::1", dst="2001:db8::2") / UDP(sport=1, dport=2), None),
    ])
    for index, (_, frame, _) in enumerate(fixtures):
        frame.time = 1000 + index / 10
    path = directory / "fixture.pcap"
    wrpcap(str(path), [frame for _, frame, _ in fixtures])
    decoded = rdpcap(str(path))
    sniffer = PacketSniffer(max_queue_size=2)
    windows = []
    for index, ((label, frame, protocol), replay) in enumerate(zip(fixtures, decoded, strict=True)):
        metadata = sniffer.extract_metadata(replay, simulation_mode=True)
        check.add("packet", label, "protocol", protocol, metadata.protocol if metadata else None)
        if metadata is None:
            continue
        windows.append(metadata)
        expected = {
            "src_ip": origin, "dst_ip": target, "packet_size": len(bytes(frame)),
            "timestamp": float(frame.time), "simulation_mode": True,
        }
        if protocol == "TCP":
            expected.update(src_port=5555, dst_port=8080, tcp_flags=label,
                            is_syn="S" in label, is_ack="A" in label, is_syn_only=label == "S")
        if protocol == "UDP":
            expected.update(src_port=40200, dst_port=161, is_udp=True)
        if protocol == "ICMP":
            expected["is_icmp"] = True
        for key, value in expected.items():
            check.add("packet", label, key, value, getattr(metadata, key), tolerance=1e-6)
    check.add("packet", "unsupported_object", "result", None, sniffer.extract_metadata(object()))
    malformed = IP(src=origin, dst=target)
    # Construct malformed IP data without DNS or a live network call.
    malformed.fields["src"] = "invalid"
    try:
        result = sniffer.extract_metadata(malformed)
    except Exception as error:
        result = type(error).__name__
    check.add("packet", "malformed_source", "reject_without_exception", None, result)
    accepted = [sniffer.enqueue_packet(windows[0]) for _ in range(3)]
    check.add("packet", "repeat_and_saturate", "accepted", [True, True, False], accepted)
    check.add("packet", "repeat_and_saturate", "drop_count", 1, sniffer.get_stats()["dropped_packets"])
    check.add("packet", "repeat_and_saturate", "duplicate_rows", 2, len(sniffer.drain_packets()))
    extractor = FeatureExtractor(window_seconds=10)
    result = extractor.extract_from_packets(windows)
    sizes = [len(bytes(frame)) for (_, frame, protocol) in fixtures if protocol]
    reference = {
        "total_packets": len(sizes), "pps": len(sizes) / 10, "bps": round(sum(sizes) / 10, 2),
        "avg_packet_size": round(sum(sizes) / len(sizes), 2), "unique_src_ips": 1, "unique_dst_ips": 1,
        "tcp_count": 5, "udp_count": 1, "icmp_count": 3, "syn_packets": 2,
        "ack_packets": 3, "syn_only_attempts": 1, "syn_ack_ratio": round(2 / 3, 3),
        "protocol_distribution": {"TCP": .5, "UDP": .1, "ICMP": .3, "OTHER": .1},
    }
    for key, value in reference.items():
        check.add("features", "offline_pcap", key, value, getattr(result, key),
                  inputs={"seconds": 10, "sizes_bytes": sizes}, unit={"bps": "bytes/s", "pps": "packets/s"}.get(key, ""))
    extractor.add_packets(windows)
    for label, now, count in (("overlapping", 1009.0, 10), ("inclusive_boundary", 1010.0, 10), ("idle", 1020.0, 0)):
        snapshot = extractor.extract(reference_time=now)
        check.add("features", label, "pps", count / 10, snapshot.pps, inputs={"reference_epoch": now})
    absent = {"icmp_type": hasattr(windows[6], "icmp_type"), "icmp_code": hasattr(windows[6], "icmp_code"),
              "fin_boolean": hasattr(windows[3], "is_fin"), "rst_boolean": hasattr(windows[4], "is_rst")}
    for key, implemented in absent.items():
        check.add("packet", "schema_capability", key, False, implemented)
    loader = ModelLoader(directory / "missing.joblib", enabled=True)
    vector = extract_feature_vector(result)
    check.add("ML", "missing_model", "fallback", False, MLInferenceEngine(loader).predict(result)["available"])
    check.add("ML", "feature_vector", "dimension", 14, len(vector))
    check.add("ML", "feature_vector", "declared_order", [float(getattr(result, key)) for key in FEATURE_NAMES], vector)


def ewma_checks(check: Checks, cfg) -> None:
    configuration = cfg.thresholds["detection"]["ewma"]
    a = Decimal(str(configuration["alpha"]))
    floor = Decimal(str(configuration["min_std_dev"]))
    k = Decimal(str(configuration["z_score_threshold"]))
    warmup = configuration["warmup_windows"]
    blank = FeatureExtractor().extract_from_packets([])
    for label, sequence in {
        "canonical": [40, 50, 60, 70],
        "constant_warmup": [40] * (warmup + 3),
        "ramp": [40] * warmup + [41, 44, 52, 62, 61, 55, 47, 28, 0],
        "confirmed_exclusion": [40] * warmup + [400, None, 45, 48],
        "extreme_finite": [40] * warmup + [10**9, 40],
    }.items():
        detector = StatisticalAnomalyDetector(configuration)
        mean = None
        variance = Decimal(0)
        count = 0
        for i, sample in enumerate(sequence):
            case = f"{label}:{i}"
            if sample is None:
                check.add("EWMA", case, "missing_omitted", float(mean), detector.mean_pps)
                continue
            excluded = label == "confirmed_exclusion" and sample == 400
            x = Decimal(sample)
            if mean is not None:
                std = max(variance.sqrt(), floor)
                threshold = float(round(mean + k * std, 3))
                trigger = count >= warmup and (x - mean) / std >= k and sample > threshold
            else:
                threshold = 0.0
                trigger = False
            expected_pre_threshold = threshold
            pre_threshold = detector.dynamic_threshold
            result = detector.evaluate(blank.model_copy(update={"pps": sample, "bps": sample * 100}),
                                       confirmed_attack=excluded, update_baseline=True)
            if not excluded:
                if mean is None:
                    mean = x
                else:
                    variance = variance * (1 - a) + a * (x - mean) ** 2
                    mean += a * (x - mean)
                count += 1
            payload = {"pps": sample, "alpha": float(a), "excluded": excluded, "count": count}
            for metric, expected, actual in (
                ("mean_pps", float(mean), detector.mean_pps),
                ("mean_bytes_per_second", float(mean * 100), detector.mean_bps),
                ("variance", float(variance), detector.variance_pps),
                ("std_dev_pps", float(max(variance.sqrt(), floor)), detector.std_dev),
                ("pre_update_threshold_pps", expected_pre_threshold, pre_threshold),
                ("warmup_count", count, detector.windows_observed),
                ("triggered", trigger, result.triggered),
            ):
                tolerance = max(1e-8, abs(expected) * 1e-12) if type(expected) is float else 0
                check.add("EWMA", case, metric, expected, actual, inputs=payload, tolerance=tolerance)
    for alpha in (0, -0.1, 1.1, float("nan")):
        check.raised("EWMA", f"alpha={alpha}", "ValueError", lambda: StatisticalAnomalyDetector({"alpha": alpha}))


def entropy_checks(check: Checks, directory: Path) -> None:
    rows = []
    for label, counts in {"empty": [], "single": [100], "two": [50, 50], "four": [25] * 4,
                          "skew": [90, 10], "eight": [25] * 8, "large": [1] * 4096,
                          "concentrated": [4095, 1]}.items():
        total = sum(counts)
        probabilities = [n / total for n in counts]
        contributions = [-p * math.log(p) / math.log(2) for p in probabilities]
        expected = math.fsum(contributions)
        items = [str(i) for i, count in enumerate(counts) for _ in range(count)]
        observed = SourceDiversityAnalyzer().analyze(items, ["destination"] * total)
        check.add("entropy", label, "entropy_bits", expected, observed["source_entropy"], tolerance=5.00001e-5)
        normalized = round(round(expected, 4) / math.log2(len(counts)), 4) if len(counts) > 1 else 0.0
        check.add("entropy", label, "normalized_entropy", normalized, observed["normalized_entropy"], tolerance=1e-10)
        for index, (count, p, component) in enumerate(zip(counts, probabilities, contributions, strict=True)):
            rows.append({"case": label, "source_index": index, "packets": count, "p": p,
                         "contribution_bits": component, "expected_bits": expected, "actual_bits": observed["source_entropy"]})
    write_csv(directory / "entropy_components.csv", rows)


def guardian_checks(check: Checks, cfg, output: Path) -> None:
    weights = cfg.thresholds["guardian"]["dai_weights"]
    budgets = cfg.thresholds["guardian"]["budgets"]
    calculator = DAICalculator(weights=weights, budgets=budgets)
    components = list(weights)
    raw_names = ("alert_rate", "queue_size", "firewall_rate", "evidence_storage_mb", "cpu_percent", "memory_percent")
    denominators = [budgets[key] for key in ("alert_rate_per_sec", "max_alert_queue", "firewall_actions_per_sec", "pcap_storage_mb", "cpu_percent", "memory_percent")]
    rows = []
    cases = {"minimum": [0] * 6, "maximum": denominators, "overflow": [x * 2 for x in denominators],
             "mixed": [2, 275, 0.4, 21, 60, 25], "fraction": [0.17, 31, 0.017, 5.5, 5.21, 35.44],
             "compatible_12_12_example": [0, 0, 0, 0, 20, 73.02]}
    for index, key in enumerate(components):
        cases[f"only_{key}"] = [value if index == i else 0 for i, value in enumerate(denominators)]
    for case, raw in cases.items():
        result = calculator.calculate(**dict(zip(raw_names, raw, strict=True)))
        reference_components = [round(min(1, x / lim), 4) for x, lim in zip(raw, denominators, strict=True)]
        expected = round(100 * math.fsum(weights[key] * fraction for key, fraction in zip(components, reference_components, strict=True)), 2)
        check.add("DAI", case, "score", expected, result["dai_score"], tolerance=1e-10)
        for key, value, limit, normalized in zip(components, raw, denominators, reference_components, strict=True):
            check.add("DAI", case, key, normalized, result["components"][key], tolerance=1e-10)
            rows.append({
                "case": case, "component": key, "raw": value, "budget": limit, "normalized": normalized,
                "weight": weights[key], "contribution_points": normalized * weights[key] * 100,
                "expected_dai": expected, "actual_dai": result["dai_score"], "difference": result["dai_score"] - expected,
                "status": "PASS" if abs(result["dai_score"] - expected) < 1e-10 else "FAIL",
            })
    write_csv(output / "dai_components.csv", rows)
    check.add("DAI", "omitted", "default_score", 0.0, calculator.calculate()["dai_score"])
    for value in (-1, float("inf"), float("nan")):
        check.raised("DAI", f"invalid_queue:{value}", "ValueError", lambda: calculator.calculate(queue_size=value))
    w2 = dict(weights)
    w2["cpu_pressure"] += .05
    w2["memory_pressure"] -= .05
    check.add("DAI", "weight_sensitivity", "delta_when_only_cpu_saturated", 5.0,
              DAICalculator(weights=w2, budgets=budgets).calculate(cpu_percent=85)["dai_score"] - calculator.calculate(cpu_percent=85)["dai_score"])
    negative = dict(weights)
    negative["cpu_pressure"] -= .20
    negative["memory_pressure"] += .20
    check.raised("DAI", "negative_weights", "ValueError", lambda: DAICalculator(weights=negative))
    check.add("legacy", "mixed", "proxy_score", 30.75, legacy_dai(.2, .4, .3, .45, 0))
    check.raised("legacy", "range", "ValueError", lambda: legacy_dai(1.1, 0, 0, 0, 0))
    started = perf_counter()
    with patch("defense_guardian.alert_pressure.time", return_value=100) as clock:
        tracker = AlertPressure(window_seconds=10)
        for duplicate, latency in ((False, 1), (True, 2), (True, 3), (False, 4)):
            tracker.record_alert(duplicate=duplicate, latency_ms=latency)
        stats = tracker.get_metrics()
        for key, value in {"alert_rate": .4, "duplicate_rate": .5, "avg_latency_ms": 2.5}.items():
            check.add("alert", "known_events", key, value, stats[key])
        clock.return_value = 110.01
        check.add("alert", "expired", "alerts_per_second", 0.0, tracker.get_alert_rate())
    check.timings["alert"] = perf_counter() - started
    started = perf_counter()
    with patch("defense_guardian.defense_budget.time", return_value=100) as clock:
        budget = DefenseBudget()
        with ThreadPoolExecutor(max_workers=4) as pool:
            approvals = list(pool.map(lambda _: budget.allow("firewall", "GUARDED"), range(12)))
        check.add("budget", "bounded_concurrent", "approvals", 5, sum(approvals))
        clock.return_value = 159.99
        check.add("budget", "no_early_replenish", "allowed", False, budget.allow("firewall", "GUARDED"))
        clock.return_value = 160
        check.add("budget", "exact_refill_boundary", "allowed", True, budget.allow("firewall", "GUARDED"))
        check.add("budget", "emergency", "allowed", False, budget.allow("pcap", "EMERGENCY"))
    check.timings["budget"] = perf_counter() - started
    sm = DefenseStateMachine()
    for i, (dai, expected) in enumerate([
        (39.99, "NORMAL"), (40, "WATCH"), (30.01, "WATCH"), (70, "GUARDED"), (40, "GUARDED"),
        (39.99, "RECOVERY"), (70, "GUARDED"), (30, "RECOVERY"), (30, "RECOVERY"), (30, "NORMAL"),
    ]):
        check.add("state", f"step:{i}", "state", expected, sm.update(dai)["state"], inputs={"dai": dai})


def risk_checks(check: Checks, cfg) -> None:
    configuration = cfg.thresholds["risk_scoring"]
    risk = RiskScorer(configuration)
    weights = configuration["weights"]
    clean = FeatureExtractor().extract_from_packets([])
    for label, scores in (("missing", {}), ("single", {"syn": 80}), ("multi", {"syn": 75, "udp": 88, "icmp": 22}), ("maximum", dict.fromkeys(weights, 100))):
        results = [DetectorResult(detector=key + "_detector", score=score, confidence=.8, attack_type=key,
                                  triggered=score >= 45) for key, score in scores.items()]
        expected = round(.55 * sum(weights[key] * scores.get(key, 0) for key in weights) + .45 * max(scores.values(), default=0), 2)
        actual, _, portions = risk.score(results)
        check.add("risk", label, "score", expected, actual, tolerance=1e-10, inputs=scores)
        for key in weights:
            check.add("risk", label, f"contribution_{key}", round(weights[key] * scores.get(key, 0), 2), portions[key])
    for score, band in ((0, "LOW"), (24, "LOW"), (24.01, "MODERATE"), (49, "MODERATE"), (49.01, "HIGH"), (74, "HIGH"), (74.01, "CRITICAL"), (100, "CRITICAL")):
        check.add("risk", f"boundary:{score}", "level", band, risk.risk_level_for(score))
    r1 = DetectorResult(detector="syn_detector", score=97, confidence=.5, attack_type="syn", triggered=True)
    r2 = DetectorResult(detector="udp_detector", score=75, confidence=.9, attack_type="udp", triggered=True)
    threat = ThreatClassifier(risk).classify(clean, [r1, r2], now_ts=100)
    check.add("classification", "confidence_times_score_priority", "primary", "udp", threat.attack_type)
    check.add("classification", "two_detectors", "confidence", .98, threat.confidence)


def detector_expectations(f, config, baseline_pps, baseline_bytes):
    """Independent score, trigger, confidence and category formulas for protocol detectors."""
    def saturate(value):
        return max(0.0, min(1.0, value))

    def quantize(terms, coefficients):
        total = 0.0
        for value, weight in zip(terms, coefficients, strict=True):
            total += saturate(value) * weight
        return round(total * 100, 2)

    sy, ud, ic, vo = (config[key] for key in ("syn_flood", "udp_flood", "icmp_flood", "volumetric"))
    syn_share = f.syn_only_attempts / f.syn_packets if f.syn_packets else 0
    syn_rate = f.syn_packets / f.window_seconds
    syn_limit = max(sy["pps_threshold"], 2.5 * (baseline_pps or 0))
    syn_score = quantize([
        f.syn_packets / (2 * sy["min_syn_packets"]),
        f.syn_ack_ratio / (2 * sy["syn_ack_ratio_threshold"]),
        syn_share / sy["min_syn_only_ratio"] if f.syn_packets >= 10 else 0,
        syn_rate / syn_limit,
    ], [.30, .30, .25, .15]) if f.syn_packets else 0.0
    syn_trigger = bool(f.syn_packets) and (syn_score >= 45 or
                  f.syn_packets >= sy["min_syn_packets"] and f.syn_ack_ratio >= sy["syn_ack_ratio_threshold"])
    syn_conf = min(.98, .20 + .25 * (f.syn_packets >= sy["min_syn_packets"])
                   + .25 * (f.syn_ack_ratio >= sy["syn_ack_ratio_threshold"])
                   + .20 * (syn_share >= sy["min_syn_only_ratio"])
                   + .10 * (f.unique_src_ips >= 5)) if f.syn_packets else .10
    udp_score = quantize([
        f.udp_pps / (1.5 * ud["pps_threshold"]), f.udp_bps / (1.5 * ud["bps_threshold"]),
        f.udp_ratio / ud["ratio_threshold"], f.dst_ip_concentration,
    ], [.35, .25, .25, .15]) if f.udp_count else 0.0
    udp_trigger = bool(f.udp_count) and (udp_score >= 45 or
                   f.udp_pps >= ud["pps_threshold"] and f.udp_ratio >= ud["ratio_threshold"])
    udp_conf = min(.96, .20 + .30 * (f.udp_pps >= ud["pps_threshold"])
                   + .20 * (f.udp_bps >= ud["bps_threshold"]) + .20 * (f.udp_ratio >= ud["ratio_threshold"])
                   + .10 * (f.dst_ip_concentration >= .70)) if f.udp_count else .10
    amplitude_hint = bool(f.udp_count) and f.avg_packet_size >= 512 and any(
        packet in ud["amplification_ports"] for packet in f.top_src_ports
    )
    icmp_score = quantize([
        f.icmp_pps / (1.5 * ic["pps_threshold"]), f.icmp_ratio / ic["ratio_threshold"],
        f.icmp_avg_size / ic["large_packet_bytes"], f.unique_src_ips / 20,
    ], [.40, .30, .20, .10]) if f.icmp_count else 0.0
    icmp_trigger = bool(f.icmp_count) and (icmp_score >= 45 or
                    f.icmp_pps >= ic["pps_threshold"] and f.icmp_ratio >= ic["ratio_threshold"])
    icmp_conf = min(.95, .20 + .35 * (f.icmp_pps >= ic["pps_threshold"])
                    + .25 * (f.icmp_ratio >= ic["ratio_threshold"])
                    + .15 * (f.icmp_avg_size >= ic["large_packet_bytes"])) if f.icmp_count else .10
    distributed = (f.unique_src_ips >= vo["min_distributed_sources"] and f.top_source_share < .35
                   and f.pps >= vo["pps_threshold"] / 2)
    if baseline_pps is not None and baseline_pps > 1:
        spike = saturate(f.pps / baseline_pps / vo["spike_multiplier"])
    elif baseline_bytes is not None and baseline_bytes > 100:
        spike = saturate(f.bps / baseline_bytes / vo["spike_multiplier"])
    else:
        spike = 0.0
    volume_score = quantize([
        f.pps / vo["pps_threshold"], f.bps / vo["bps_threshold"], spike,
        f.unique_src_ips / (2 * vo["min_distributed_sources"]) if distributed else 0,
        (max(f.tcp_ratio, f.udp_ratio, f.icmp_ratio) - .5) / .45,
    ], [.35, .25, .15, .15, .10]) if f.total_packets else 0.0
    volume_trigger = bool(f.total_packets) and (volume_score >= 45 or
                     f.pps >= vo["pps_threshold"] and (distributed or f.bps >= vo["bps_threshold"]))
    volume_conf = min(.95, .20 + .30 * (f.pps >= vo["pps_threshold"]) + .20 * (f.bps >= vo["bps_threshold"])
                      + .20 * distributed + .10 * (spike >= .8)) if f.total_packets else .10
    return (
        ("SYN", syn_score, syn_trigger, syn_conf, "TCP_SYN_FLOOD_SUSPECTED"),
        ("UDP", udp_score, udp_trigger, udp_conf,
         "UDP_AMPLIFICATION_SUSPECTED" if amplitude_hint else "UDP_FLOOD_SUSPECTED"),
        ("ICMP", icmp_score, icmp_trigger, icmp_conf, "ICMP_FLOOD_SUSPECTED"),
        ("volumetric", volume_score, volume_trigger, volume_conf,
         "DISTRIBUTED_VOLUMETRIC_FLOOD_SUSPECTED" if distributed else "VOLUMETRIC_FLOOD_SUSPECTED"),
    )


def detector_checks(check: Checks, cfg) -> None:
    """Compare each vector's exact score and trigger to an independent numeric specification."""
    from detection.icmp_detector import IcmpFloodDetector
    from detection.syn_detector import SynFloodDetector
    from detection.udp_detector import UdpFloodDetector
    from detection.volumetric_detector import VolumetricFloodDetector
    from validation.experiment import CASES, safe_packet_batch

    config = cfg.thresholds["detection"]
    classes = {
        "syn": SynFloodDetector(config["syn_flood"]),
        "udp": UdpFloodDetector(config["udp_flood"]),
        "icmp": IcmpFloodDetector(config["icmp_flood"]),
        "volume": VolumetricFloodDetector(config["volumetric"]),
    }
    extractor = FeatureExtractor(config["window_seconds"])
    scenarios = {case.key: safe_packet_batch(case, 10000, 11) for case in CASES}
    scenarios["empty"] = []
    # Same UDP volume with a common UDP source port, then with an ordinary source port.
    scenarios["udp_amplification_port"] = [
        packet.model_copy(update={"src_port": 53}) for packet in scenarios["T06"]
    ]
    for case, packets in scenarios.items():
        f = extractor.extract_from_packets(packets)
        baseline_pps, baseline_bytes = 8.0, 720.0
        actual = (
            classes["syn"].detect(f, baseline_pps), classes["udp"].detect(f), classes["icmp"].detect(f),
            classes["volume"].detect(f, baseline_pps, baseline_bytes),
        )
        results = [(name, result, score, trigger, confidence, category)
                   for (name, score, trigger, confidence, category), result in
                   zip(detector_expectations(f, config, baseline_pps, baseline_bytes), actual, strict=True)]
        inputs = {"pps": f.pps, "bytes_per_second": f.bps, "sources": f.unique_src_ips, "top_share": f.top_source_share}
        for family, result, score, trigger, confidence, category in results:
            check.add(family, case, "score", score, result.score, inputs=inputs)
            check.add(family, case, "trigger", bool(trigger), result.triggered)
            check.add(family, case, "confidence", round(confidence, 3), result.confidence)
            check.add(family, case, "label", category, result.attack_type)
        if case == "T09":
            highest = max(Counter(packet.src_ip for packet in packets).values()) / f.window_seconds
            check.add("volumetric", case, "all_sources_below_1_5_pps", True, highest < 1.5)
            check.add("volumetric", case, "distributed_label", True, results[-1][1].details["distributed"])


def run(directory: Path, output: Path, filename="FORMULA_VALIDATION.csv") -> list[dict]:
    check = Checks()
    config = settings_for(directory)
    with localcontext() as context:
        context.prec = 42
        packet_checks(check, directory)
        started = perf_counter()
        ewma_checks(check, config)
        check.timings["EWMA"] = perf_counter() - started
        entropy_checks(check, output)
        guardian_checks(check, config, output)
        risk_checks(check, config)
        detector_checks(check, config)
    write_csv(output / filename, check.rows)
    write_json(output / "formula_timings.json", check.timings)
    return check.rows


if __name__ == "__main__":
    from argparse import ArgumentParser
    from tempfile import TemporaryDirectory

    parser = ArgumentParser()
    parser.add_argument("--filename", default="FORMULA_VALIDATION.csv")
    args = parser.parse_args()
    with TemporaryDirectory(prefix="netaegis-formulas-") as temp:
        rows = run(Path(temp), Path("artifacts/validation"), args.filename)
    print(json.dumps({"checks": len(rows), "failures": [row for row in rows if row["status"] == "FAIL"]}, indent=2))
