"""Synthetic traffic and defensive-workload scenarios for safe NetAegis testing."""

from __future__ import annotations

import time
from typing import Any

from detection.models import PacketMetadata

SCENARIOS: dict[str, dict[str, Any]] = {
    "normal": {
        "name": "Normal Traffic",
        "description": "Balanced TCP/UDP/ICMP baseline traffic from modest sources.",
        "ground_truth_attack": False,
    },
    "syn_flood": {
        "name": "TCP SYN Flood",
        "description": "High-rate SYN-only TCP flood with strong SYN/ACK imbalance.",
        "ground_truth_attack": True,
    },
    "udp_flood": {
        "name": "UDP Flood",
        "description": "Sustained high-rate UDP burst targeting lab destination.",
        "ground_truth_attack": True,
    },
    "icmp_flood": {
        "name": "ICMP Flood",
        "description": "Elevated large-payload ICMP echo flood.",
        "ground_truth_attack": True,
    },
    "distributed": {
        "name": "Distributed Source Traffic",
        "description": "Many unique source IPs generating aggregate volumetric pressure.",
        "ground_truth_attack": True,
    },
    "volumetric_spike": {
        "name": "Sudden Volumetric Spike",
        "description": "Abrupt multi-protocol packet and bandwidth surge.",
        "ground_truth_attack": True,
    },
    "mixed": {
        "name": "Mixed Traffic Simulation",
        "description": "Combined TCP SYN, UDP, ICMP, and normal background traffic.",
        "ground_truth_attack": True,
    },
    "duplicate_alerts": {
        "name": "Duplicate Alert Pressure",
        "description": "Repeated identical alert bursts testing deduplication and WATCH state.",
        "ground_truth_attack": True,
    },
    "high_workload": {
        "name": "High Defensive Workload",
        "description": "Heavy alert, queue, firewall, and evidence load triggering GUARDED state.",
        "ground_truth_attack": True,
    },
    "recovery": {
        "name": "Post-Incident Recovery",
        "description": "Low-pressure traffic allowing gradual RECOVERY back to NORMAL.",
        "ground_truth_attack": False,
    },
}


def generate_scenario_packets(
    scenario: str,
    intensity: int = 1,
    now_ts: float | None = None,
    source_count: int | None = None,
) -> list[PacketMetadata]:
    """Generate synthetic PacketMetadata using RFC 5737 TEST-NET lab addresses only."""
    ts = now_ts if now_ts is not None else time.time()
    scale = max(1, min(int(intensity), 10))
    src_cap = max(1, min(int(source_count), 200)) if source_count is not None else None
    packets: list[PacketMetadata] = []
    dst_ip = "10.0.0.5"

    if scenario == "normal":
        sources = src_cap or 8
        for i in range(15 * scale):
            src = f"192.0.2.{(i % sources) + 10}"
            if i % 5 == 0:
                packets.append(
                    PacketMetadata(
                        timestamp=ts,
                        src_ip=src,
                        dst_ip=dst_ip,
                        src_port=40000 + i,
                        dst_port=53,
                        protocol="UDP",
                        packet_size=96,
                        is_udp=True,
                        simulation_mode=True,
                    )
                )
            else:
                is_syn = i % 4 == 0
                packets.append(
                    PacketMetadata(
                        timestamp=ts,
                        src_ip=src,
                        dst_ip=dst_ip,
                        src_port=50000 + i,
                        dst_port=443,
                        protocol="TCP",
                        packet_size=128,
                        tcp_flags="S" if is_syn else "A",
                        is_syn=is_syn,
                        is_ack=not is_syn,
                        is_syn_only=is_syn,
                        simulation_mode=True,
                    )
                )
    elif scenario == "syn_flood":
        sources = src_cap or 1
        for i in range(120 * scale):
            src = f"198.51.100.{77 if sources == 1 else (i % sources) + 10}"
            packets.append(
                PacketMetadata(
                    timestamp=ts,
                    src_ip=src,
                    dst_ip=dst_ip,
                    src_port=10000 + (i % 500),
                    dst_port=80,
                    protocol="TCP",
                    packet_size=64,
                    tcp_flags="S",
                    is_syn=True,
                    is_ack=False,
                    is_syn_only=True,
                    simulation_mode=True,
                )
            )
    elif scenario == "udp_flood":
        sources = src_cap or 5
        for i in range(180 * scale):
            packets.append(
                PacketMetadata(
                    timestamp=ts,
                    src_ip=f"203.0.113.{(i % sources) + 10}",
                    dst_ip=dst_ip,
                    src_port=20000 + (i % 200),
                    dst_port=8080,
                    protocol="UDP",
                    packet_size=512,
                    is_udp=True,
                    simulation_mode=True,
                )
            )
    elif scenario == "icmp_flood":
        sources = src_cap or 6
        for i in range(140 * scale):
            packets.append(
                PacketMetadata(
                    timestamp=ts,
                    src_ip=f"198.51.100.{(i % sources) + 20}",
                    dst_ip=dst_ip,
                    protocol="ICMP",
                    packet_size=768,
                    is_icmp=True,
                    simulation_mode=True,
                )
            )
    elif scenario == "distributed":
        sources = src_cap or 200
        for i in range(260 * scale):
            idx = i % sources
            third = (idx // 200) % 2
            src = f"198.51.{100 + third}.{(idx % 200) + 1}"
            packets.append(
                PacketMetadata(
                    timestamp=ts,
                    src_ip=src,
                    dst_ip=dst_ip,
                    src_port=30000 + (i % 1000),
                    dst_port=443,
                    protocol="TCP",
                    packet_size=256,
                    tcp_flags="S",
                    is_syn=True,
                    is_syn_only=True,
                    simulation_mode=True,
                )
            )
    elif scenario == "mixed":
        sources = src_cap or 25
        for i in range(220 * scale):
            src = f"203.0.113.{(i % sources) + 1}"
            mod = i % 5
            if mod in (0, 1):
                packets.append(
                    PacketMetadata(
                        timestamp=ts,
                        src_ip=src,
                        dst_ip=dst_ip,
                        src_port=12000 + (i % 400),
                        dst_port=80,
                        protocol="TCP",
                        packet_size=96,
                        tcp_flags="S",
                        is_syn=True,
                        is_syn_only=True,
                        simulation_mode=True,
                    )
                )
            elif mod == 2:
                packets.append(
                    PacketMetadata(
                        timestamp=ts,
                        src_ip=src,
                        dst_ip=dst_ip,
                        src_port=22000 + (i % 400),
                        dst_port=5353,
                        protocol="UDP",
                        packet_size=512,
                        is_udp=True,
                        simulation_mode=True,
                    )
                )
            elif mod == 3:
                packets.append(
                    PacketMetadata(
                        timestamp=ts,
                        src_ip=src,
                        dst_ip=dst_ip,
                        protocol="ICMP",
                        packet_size=640,
                        is_icmp=True,
                        simulation_mode=True,
                    )
                )
            else:
                packets.append(
                    PacketMetadata(
                        timestamp=ts,
                        src_ip=f"192.0.2.{(i % 6) + 10}",
                        dst_ip=dst_ip,
                        src_port=44000 + (i % 200),
                        dst_port=443,
                        protocol="TCP",
                        packet_size=128,
                        tcp_flags="A",
                        is_ack=True,
                        simulation_mode=True,
                    )
                )
    elif scenario in {"volumetric_spike", "high_workload", "duplicate_alerts"}:
        sources = src_cap or 50
        count = (280 if scenario == "volumetric_spike" else 160) * scale
        for i in range(count):
            src = "203.0.113.55" if scenario == "duplicate_alerts" else f"203.0.113.{(i % sources) + 1}"
            if i % 2 == 0:
                packets.append(
                    PacketMetadata(
                        timestamp=ts,
                        src_ip=src,
                        dst_ip=dst_ip,
                        src_port=15000 + (i % 400),
                        dst_port=80,
                        protocol="TCP",
                        packet_size=600,
                        tcp_flags="S",
                        is_syn=True,
                        is_syn_only=True,
                        simulation_mode=True,
                    )
                )
            else:
                packets.append(
                    PacketMetadata(
                        timestamp=ts,
                        src_ip=src,
                        dst_ip=dst_ip,
                        src_port=25000 + (i % 400),
                        dst_port=9000,
                        protocol="UDP",
                        packet_size=700,
                        is_udp=True,
                        simulation_mode=True,
                    )
                )
    elif scenario == "recovery":
        for i in range(10):
            packets.append(
                PacketMetadata(
                    timestamp=ts,
                    src_ip=f"192.0.2.{(i % 4) + 1}",
                    dst_ip=dst_ip,
                    src_port=45000 + i,
                    dst_port=443,
                    protocol="TCP",
                    packet_size=120,
                    tcp_flags="A",
                    is_ack=True,
                    simulation_mode=True,
                )
            )
    else:
        raise ValueError(f"Unknown simulation scenario: {scenario}")

    return packets
