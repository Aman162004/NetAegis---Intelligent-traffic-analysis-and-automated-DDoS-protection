"""Detection engine tests covering normal traffic, SYN/UDP/ICMP/distributed floods, and EWMA baseline protection."""

import time

from config.settings import get_settings
from detection.traffic_analyzer import TrafficAnalyzer
from simulation.scenarios import generate_scenario_packets


def test_normal_traffic_does_not_trigger_critical_attack():
    analyzer = TrafficAnalyzer(thresholds=get_settings().thresholds)
    pkts = generate_scenario_packets("normal", intensity=1, now_ts=time.time())
    analyzer.ingest_packets(pkts)
    _, threat, _ = analyzer.analyze_current_window()
    assert threat.status == "NORMAL"
    assert threat.risk_level in {"LOW", "MODERATE"}


def test_syn_imbalance_raises_tcp_syn_detection():
    analyzer = TrafficAnalyzer(thresholds=get_settings().thresholds)
    pkts = generate_scenario_packets("syn_flood", intensity=1, now_ts=time.time())
    analyzer.ingest_packets(pkts)
    _, threat, dets = analyzer.analyze_current_window()
    syn_det = next(d for d in dets if d.detector == "syn_detector")
    assert syn_det.triggered is True
    assert threat.attack_type == "TCP_SYN_FLOOD_SUSPECTED"
    assert threat.status != "NORMAL"


def test_udp_heavy_traffic_triggers_udp_analysis():
    analyzer = TrafficAnalyzer(thresholds=get_settings().thresholds)
    pkts = generate_scenario_packets("udp_flood", intensity=4, now_ts=time.time())
    analyzer.ingest_packets(pkts)
    _, threat, dets = analyzer.analyze_current_window()
    udp_det = next(d for d in dets if d.detector == "udp_detector")
    assert udp_det.triggered is True
    assert threat.attack_type in {"UDP_FLOOD_SUSPECTED", "UDP_AMPLIFICATION_SUSPECTED"}


def test_icmp_heavy_traffic_triggers_icmp_analysis():
    analyzer = TrafficAnalyzer(thresholds=get_settings().thresholds)
    pkts = generate_scenario_packets("icmp_flood", intensity=3, now_ts=time.time())
    analyzer.ingest_packets(pkts)
    _, threat, dets = analyzer.analyze_current_window()
    icmp_det = next(d for d in dets if d.detector == "icmp_detector")
    assert icmp_det.triggered is True
    assert threat.attack_type == "ICMP_FLOOD_SUSPECTED"


def test_distributed_source_traffic_evaluated_at_aggregate_level():
    analyzer = TrafficAnalyzer(thresholds=get_settings().thresholds)
    pkts = generate_scenario_packets("distributed", intensity=5, now_ts=time.time())
    analyzer.ingest_packets(pkts)
    features, threat, dets = analyzer.analyze_current_window()
    vol_det = next(d for d in dets if d.detector == "volumetric_detector")
    assert features.unique_src_ips >= 50
    assert threat.distributed_attack is True
    assert threat.source_ip is None
    assert vol_det.triggered is True


def test_ewma_baseline_does_not_learn_confirmed_attack_windows():
    analyzer = TrafficAnalyzer(thresholds=get_settings().thresholds)
    now = time.time()
    for _ in range(10):
        analyzer.feature_extractor.clear()
        analyzer.ingest_packets(generate_scenario_packets("normal", intensity=1, now_ts=now))
        analyzer.analyze_current_window(reference_time=now)

    baseline_before = analyzer.anomaly_detector.mean_pps
    assert baseline_before is not None

    analyzer.feature_extractor.clear()
    analyzer.ingest_packets(generate_scenario_packets("volumetric_spike", intensity=5, now_ts=now))
    _, threat, _ = analyzer.analyze_current_window(reference_time=now)
    assert threat.status == "CONFIRMED_ATTACK"
    assert analyzer.anomaly_detector.mean_pps == baseline_before
