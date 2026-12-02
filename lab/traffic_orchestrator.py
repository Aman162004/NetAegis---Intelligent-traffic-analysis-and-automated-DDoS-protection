"""Seeded, observation-only trace generation. This module has no network I/O."""

from dataclasses import dataclass
from random import Random

from detection.models import PacketMetadata


@dataclass
class Window:
    start: int
    end: int
    packets: list[PacketMetadata]
    original_times: list[str] | None = None


def randomized_trace(seed: int, width: int):
    """Return disjoint windows and a separate manifest, keyed by window start."""
    rng = Random(seed)
    start = 1_750_000_000
    clients = [f"192.0.2.{index}" for index in rng.sample(range(1, 255), 110)]
    server = f"198.51.100.{rng.randrange(1, 255)}"
    windows, truth = [], []
    cases = ["mixed", "tcp_sessions", "udp_burst", "icmp_checks", "idle", "busy_mix",
             "incomplete_tcp", "udp_load", "icmp_load", "byte_load", "distributed",
             "low_rate_tcp", "low_rate_volume"] * 2
    rng.shuffle(cases)

    for index, kind in enumerate(["baseline"] * 12 + cases):
        active = rng.sample(clients, rng.randint(40, 100) if kind == "distributed" else rng.randint(1, 24))
        onset = start + rng.uniform(0.25, width * 0.35)
        packets = []

        def packet(protocol, flags="", size=None, reply=False, flow=None, timestamp=None):
            source, port = flow if flow else (rng.choice(active), rng.randrange(1024, 65536))
            endpoint = 8080 if protocol == "TCP" else 9000
            has_ports = protocol in {"TCP", "UDP"}
            packets.append(PacketMetadata(
                timestamp=timestamp if timestamp is not None else rng.uniform(onset, start + width - .001),
                src_ip=server if reply else source, dst_ip=source if reply else server, protocol=protocol,
                src_port=(endpoint if reply else port) if has_ports else None,
                dst_port=(port if reply else endpoint) if has_ports else None,
                packet_size=size if size is not None else rng.randint(64, 600),
                tcp_flags=flags, is_syn="S" in flags, is_ack="A" in flags,
                is_syn_only=flags == "S", is_udp=protocol == "UDP", is_icmp=protocol == "ICMP",
                simulation_mode=True,
            ))

        if kind != "idle":
            for _ in range(rng.randint(10, 72)):
                protocol = rng.choice(("TCP", "TCP", "UDP", "ICMP", "OTHER"))
                packet(protocol, "A" if protocol == "TCP" else "", rng.randint(64, 220))

        if kind in {"tcp_sessions", "busy_mix"}:
            for _ in range(rng.randint(12, 100)):
                flow = rng.choice(active), rng.randrange(1024, 65536)
                event = rng.uniform(onset, start + width - .10)
                for offset, (flags, reply) in enumerate(
                    (("S", False), ("SA", True), ("A", False), ("PA", False),
                     ("PA", True), ("FA", True), ("FA", False), ("A", True))
                ):
                    packet("TCP", flags, rng.randint(64, 1200) if flags == "PA" else 64,
                           reply, flow, event + offset * .01)
        if kind in {"udp_burst", "icmp_checks", "busy_mix"}:
            protocol = "ICMP" if kind == "icmp_checks" else "UDP"
            for _ in range(rng.randint(10, 410 if protocol == "UDP" else 80)):
                packet(protocol, size=rng.randint(64, 850), reply=rng.random() < .4)

        signature = {
            "incomplete_tcp": ("TCP", "S", (220, 1600), (60, 104)),
            "udp_load": ("UDP", "", (320, 1500), (300, 1450)),
            "icmp_load": ("ICMP", "", (220, 900), (300, 1450)),
            "byte_load": ("OTHER", "", (400, 2100), (740, 1500)),
            "distributed": ("UDP", "", (380, 2000), (200, 1400)),
            "low_rate_tcp": ("TCP", "S", (8, 70), (60, 100)),
            "low_rate_volume": ("OTHER", "", (60, 390), (64, 300)),
        }.get(kind)
        if signature:
            protocol, flags, count_range, size_range = signature
            for _ in range(rng.randint(*count_range)):
                packet(protocol, flags, rng.randint(*size_range))

        packets.sort(key=lambda item: item.timestamp)
        windows.append(Window(start, start + width, packets))
        truth.append({"window_start": start, "label": kind, "attack": signature is not None,
                      "scored": index >= 12, "source_pool_size": len(active),
                      "onset_epoch": onset if signature else None})
        start += width
    return windows, truth


def backlog_trace(seed: int, width: int):
    """Build a finite observation workload for a paced drain and quiet period."""
    rng = Random(seed)
    start = 1_760_000_000
    sources = [f"192.0.2.{index}" for index in rng.sample(range(1, 255), 22)]
    server = f"198.51.100.{rng.randrange(1, 255)}"
    windows, truth = [], []
    for index in range(176):
        start_at = start + width * index
        packets = []
        if index < 172:
            for _ in range(rng.randint(120, 220)):
                packets.append(PacketMetadata(
                    timestamp=rng.uniform(start_at, start_at + width - .001),
                    src_ip=rng.choice(sources), dst_ip=server, protocol="UDP",
                    src_port=rng.randint(1024, 65535), dst_port=9000, packet_size=rng.randint(280, 1000),
                    is_udp=True, simulation_mode=True,
                ))
        packets.sort(key=lambda item: item.timestamp)
        windows.append(Window(start_at, start_at + width, packets))
        truth.append({"window_start": start_at, "label": "offline_workload", "attack": None, "scored": False})
    return windows, truth
