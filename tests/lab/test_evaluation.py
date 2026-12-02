from decimal import Decimal

import pytest
from scapy.all import Ether, ICMP, IP, TCP, UDP, PcapWriter

from core_runtime import NetAegisRuntime
from defense_guardian.guardian_engine import GuardianEngine
from lab.ground_truth import recorded_truth
from lab.pcap_ingestion import read_capture
from lab.traffic_orchestrator import randomized_trace
from validation.common import close_validation_logs, settings_for


def test_randomized_trace_repeats_by_seed_and_does_not_label_packets():
    windows, labels = randomized_trace(17, 10)
    same_windows, same_labels = randomized_trace(17, 10)
    other, other_labels = randomized_trace(19, 10)
    assert windows == same_windows and labels == same_labels
    assert windows != other and labels != other_labels
    assert all("label" not in packet.model_dump() and window.start <= packet.timestamp < window.end
               for window in windows for packet in window.packets)
    assert any(label["attack"] for label in labels if label["scored"])
    assert any(not label["attack"] for label in labels if label["scored"])


def test_capture_order_empty_bin_exact_edges_and_independent_labels(tmp_path):
    sample = tmp_path / "benign.pcap"
    with PcapWriter(str(sample), nano=True) as writer:
        for value in ("1700000000.123456789", "1700000030.012345678", "1700000010.000000000"):
            link = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
            packet = link / IP(src="192.0.2.6", dst="198.51.100.5") / UDP(sport=45123, dport=8000)
            packet.time = Decimal(value)
            writer.write(packet)
    windows, info = read_capture(sample, 10, 100, 5)
    assert [len(window.packets) for window in windows] == [1, 1, 0, 1]
    assert windows[0].original_times == ["1700000000.123456789"]
    assert info["out_of_order_records"] == 1

    manifest = tmp_path / "independent.csv"
    manifest.write_text("start_epoch,end_epoch,label,attack\n1700000010,1700000020,benign,false\n"
                        "1700000021,1700000040,attack,true\n")
    labels = recorded_truth(windows, manifest)
    assert [label["scored"] for label in labels] == [False, True, False, False]
    assert labels[1]["attack"] is False and labels[2]["attack"] is None


def test_icmp_quote_and_fixed_window_go_through_runtime(tmp_path):
    cfg = settings_for(tmp_path, simulation_enabled=False)
    runtime = NetAegisRuntime(cfg)
    try:
        router = IP(src="192.0.2.5", dst="198.51.100.12") / ICMP(type=3)
        quote = IP(src="198.51.100.12", dst="192.0.2.5") / TCP(sport=40000, dport=179)
        metadata = runtime.sniffer.extract_metadata(router / quote)
        assert metadata.protocol == "ICMP" and metadata.src_port is None
        first = runtime.process_packets([metadata], reference_time=20, input_mode="offline_pcap",
                                        fixed_window=True, persist=False)
        second = runtime.process_packets([], reference_time=30, input_mode="offline_pcap",
                                         fixed_window=True, persist=False)
        assert first["traffic"]["icmp_count"] == 1 and second["traffic"]["icmp_count"] == 0
        assert first["topology"]["nodes"][0]["pps"] == .1
        assert first["timestamp"] == "1970-01-01T00:00:20+00:00"
        assert second["input_mode"] == "offline_pcap"
        assert runtime.sniffer.get_stats()["captured_packets"] == 0
    finally:
        close_validation_logs()


def test_labels_must_be_disjoint(tmp_path):
    manifest = tmp_path / "bad.csv"
    manifest.write_text("start_epoch,end_epoch,label,attack\n1,3,benign,false\n2,4,attack,true\n")
    with pytest.raises(ValueError, match="disjoint"):
        recorded_truth([], manifest)


def test_guardian_applies_the_configured_recovery_step():
    guardian = GuardianEngine(config={"recovery_step_rate": .4})
    machine = guardian.state_machine
    machine.update(45)
    machine.update(30)
    assert machine.update(35)["recovery"]["restoration_factor"] == .5
