"""Feature preprocessing pipeline matching live NetAegis TrafficFeatures."""

from __future__ import annotations

from detection.models import TrafficFeatures

FEATURE_NAMES: tuple[str, ...] = (
    "pps",
    "avg_packet_size",
    "bps",
    "tcp_ratio",
    "udp_ratio",
    "icmp_ratio",
    "unique_src_ips",
    "unique_dst_ips",
    "syn_packets",
    "ack_packets",
    "syn_ack_ratio",
    "syn_only_attempts",
    "source_entropy",
    "dst_ip_concentration",
)


def extract_feature_vector(features: TrafficFeatures) -> list[float]:
    """Convert TrafficFeatures into a deterministic numeric feature vector."""
    return [
        float(features.pps),
        float(features.avg_packet_size),
        float(features.bps),
        float(features.tcp_ratio),
        float(features.udp_ratio),
        float(features.icmp_ratio),
        float(features.unique_src_ips),
        float(features.unique_dst_ips),
        float(features.syn_packets),
        float(features.ack_packets),
        float(features.syn_ack_ratio),
        float(features.syn_only_attempts),
        float(features.source_entropy),
        float(features.dst_ip_concentration),
    ]
