"""Sliding-window traffic feature extraction engine with bounded memory."""

from __future__ import annotations

import time
from collections import Counter, deque
from datetime import datetime, timezone
from threading import Lock
from typing import Iterable

from detection.models import PacketMetadata, TrafficFeatures
from detection.source_diversity import SourceDiversityAnalyzer


class FeatureExtractor:
    """Converts raw PacketMetadata observations into TrafficFeatures over a rolling window."""

    def __init__(self, window_seconds: int = 10, max_packets: int = 20000) -> None:
        if window_seconds <= 0:
            raise ValueError("window_seconds must be positive")
        if max_packets <= 0:
            raise ValueError("max_packets must be positive")
        self.window_seconds = float(window_seconds)
        self.max_packets = max_packets
        self._packets: deque[PacketMetadata] = deque()
        self._lock = Lock()
        self._diversity = SourceDiversityAnalyzer()

    def add_packet(self, packet: PacketMetadata) -> None:
        with self._lock:
            self._packets.append(packet)
            while len(self._packets) > self.max_packets:
                self._packets.popleft()

    def add_packets(self, packets: Iterable[PacketMetadata]) -> None:
        with self._lock:
            for pkt in packets:
                self._packets.append(pkt)
            while len(self._packets) > self.max_packets:
                self._packets.popleft()

    def clear(self) -> None:
        with self._lock:
            self._packets.clear()

    def _window_snapshot(self, reference_time: float | None = None) -> list[PacketMetadata]:
        now = reference_time if reference_time is not None else time.time()
        with self._lock:
            if self._packets and reference_time is None:
                # If simulated packets use recent timestamps, keep relative to latest or wall clock
                latest = self._packets[-1].timestamp
                if latest > now:
                    now = latest
            cutoff = now - self.window_seconds
            while self._packets and self._packets[0].timestamp < cutoff:
                self._packets.popleft()
            return list(self._packets)

    def extract_from_packets(
        self,
        packets: list[PacketMetadata],
        window_seconds: float | None = None,
    ) -> TrafficFeatures:
        """Compute TrafficFeatures directly from an explicit packet list."""
        win = float(window_seconds or self.window_seconds)
        total = len(packets)
        if total == 0:
            return TrafficFeatures(
                timestamp=datetime.now(timezone.utc).isoformat(),
                window_seconds=win,
                total_packets=0,
                pps=0.0,
                avg_packet_size=0.0,
                bps=0.0,
                tcp_count=0,
                udp_count=0,
                icmp_count=0,
                tcp_ratio=0.0,
                udp_ratio=0.0,
                icmp_ratio=0.0,
                unique_src_ips=0,
                unique_dst_ips=0,
                unique_src_ports=0,
                unique_dst_ports=0,
                syn_packets=0,
                ack_packets=0,
                syn_ack_ratio=0.0,
                syn_only_attempts=0,
                tcp_percentage=0.0,
            )

        total_bytes = sum(p.packet_size for p in packets)
        tcp_packets = [p for p in packets if p.protocol == "TCP"]
        udp_packets = [p for p in packets if p.protocol == "UDP"]
        icmp_packets = [p for p in packets if p.protocol == "ICMP"]

        tcp_count = len(tcp_packets)
        udp_count = len(udp_packets)
        icmp_count = len(icmp_packets)

        syn_packets = sum(1 for p in tcp_packets if p.is_syn)
        ack_packets = sum(1 for p in tcp_packets if p.is_ack)
        syn_only_attempts = sum(1 for p in tcp_packets if p.is_syn_only)
        syn_ack_ratio = (
            float(syn_packets) / ack_packets
            if ack_packets > 0
            else float(syn_packets)
        )

        src_ips = [p.src_ip for p in packets]
        dst_ips = [p.dst_ip for p in packets]
        src_ports = [p.src_port for p in packets if p.src_port is not None]
        dst_ports = [p.dst_port for p in packets if p.dst_port is not None]

        div = self._diversity.analyze(src_ips, dst_ips)

        proto_counter = Counter(p.protocol for p in packets)
        protocol_distribution = {
            proto: round(cnt / total, 4) for proto, cnt in proto_counter.items()
        }

        udp_bytes = sum(p.packet_size for p in udp_packets)
        icmp_avg_size = (
            round(sum(p.packet_size for p in icmp_packets) / icmp_count, 2)
            if icmp_count > 0
            else 0.0
        )

        top_src_ports = [port for port, _ in Counter(src_ports).most_common(5)]
        top_dst_ports = [port for port, _ in Counter(dst_ports).most_common(5)]
        sim_mode = any(p.simulation_mode for p in packets)

        return TrafficFeatures(
            timestamp=datetime.now(timezone.utc).isoformat(),
            window_seconds=win,
            total_packets=total,
            pps=round(total / win, 3),
            avg_packet_size=round(total_bytes / total, 2),
            bps=round(total_bytes / win, 2),
            tcp_count=tcp_count,
            udp_count=udp_count,
            icmp_count=icmp_count,
            tcp_ratio=round(tcp_count / total, 4),
            udp_ratio=round(udp_count / total, 4),
            icmp_ratio=round(icmp_count / total, 4),
            unique_src_ips=int(div["unique_src_ips"]),
            unique_dst_ips=int(div["unique_dst_ips"]),
            unique_src_ports=len(set(src_ports)),
            unique_dst_ports=len(set(dst_ports)),
            syn_packets=syn_packets,
            ack_packets=ack_packets,
            syn_ack_ratio=round(syn_ack_ratio, 3),
            syn_only_attempts=syn_only_attempts,
            tcp_percentage=round((tcp_count / total) * 100.0, 2),
            source_ip_distribution=div["source_ip_distribution"],  # type: ignore[arg-type]
            top_source_ip=div["top_source_ip"],  # type: ignore[arg-type]
            top_source_share=float(div["top_source_share"]),  # type: ignore[arg-type]
            dst_ip_concentration=float(div["dst_ip_concentration"]),  # type: ignore[arg-type]
            top_dst_ip=div["top_dst_ip"],  # type: ignore[arg-type]
            source_entropy=float(div["source_entropy"]),  # type: ignore[arg-type]
            protocol_distribution=protocol_distribution,
            traffic_concentration=max(
                float(div["top_source_share"]),  # type: ignore[arg-type]
                float(div["dst_ip_concentration"]),  # type: ignore[arg-type]
            ),
            udp_pps=round(udp_count / win, 3),
            udp_bps=round(udp_bytes / win, 2),
            icmp_pps=round(icmp_count / win, 3),
            icmp_avg_size=icmp_avg_size,
            top_src_ports=top_src_ports,
            top_dst_ports=top_dst_ports,
            simulation_mode=sim_mode,
        )

    def extract(self, reference_time: float | None = None) -> TrafficFeatures:
        """Compute TrafficFeatures from the current rolling window."""
        packets = self._window_snapshot(reference_time=reference_time)
        return self.extract_from_packets(packets, window_seconds=self.window_seconds)
