"""Typed data models for NetAegis packet capture, features, and threat detections."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from pydantic import BaseModel, Field


class PacketMetadata(BaseModel):
    """Normalized metadata extracted from an observed or simulated IPv4 packet."""

    timestamp: float
    src_ip: str
    dst_ip: str
    src_port: int | None = None
    dst_port: int | None = None
    protocol: str  # TCP, UDP, ICMP, OTHER
    packet_size: int = Field(ge=0)
    tcp_flags: str = ""
    is_syn: bool = False
    is_ack: bool = False
    is_syn_only: bool = False
    is_udp: bool = False
    is_icmp: bool = False
    simulation_mode: bool = False


class TrafficFeatures(BaseModel):
    """Aggregated traffic-window statistics produced by FeatureExtractor."""

    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    window_seconds: float = Field(gt=0)
    total_packets: int = Field(ge=0)
    pps: float = Field(ge=0.0)
    avg_packet_size: float = Field(ge=0.0)
    bps: float = Field(ge=0.0)

    tcp_count: int = Field(ge=0)
    udp_count: int = Field(ge=0)
    icmp_count: int = Field(ge=0)
    tcp_ratio: float = Field(ge=0.0, le=1.0)
    udp_ratio: float = Field(ge=0.0, le=1.0)
    icmp_ratio: float = Field(ge=0.0, le=1.0)

    unique_src_ips: int = Field(ge=0)
    unique_dst_ips: int = Field(ge=0)
    unique_src_ports: int = Field(ge=0)
    unique_dst_ports: int = Field(ge=0)

    syn_packets: int = Field(ge=0)
    ack_packets: int = Field(ge=0)
    syn_ack_ratio: float = Field(ge=0.0)
    syn_only_attempts: int = Field(ge=0)
    tcp_percentage: float = Field(ge=0.0, le=100.0)

    source_ip_distribution: dict[str, float] = Field(default_factory=dict)
    top_source_ip: str | None = None
    top_source_share: float = Field(default=0.0, ge=0.0, le=1.0)
    dst_ip_concentration: float = Field(default=0.0, ge=0.0, le=1.0)
    top_dst_ip: str | None = None
    source_entropy: float = Field(default=0.0, ge=0.0)
    protocol_distribution: dict[str, float] = Field(default_factory=dict)
    traffic_concentration: float = Field(default=0.0, ge=0.0, le=1.0)

    udp_pps: float = Field(default=0.0, ge=0.0)
    udp_bps: float = Field(default=0.0, ge=0.0)
    icmp_pps: float = Field(default=0.0, ge=0.0)
    icmp_avg_size: float = Field(default=0.0, ge=0.0)
    top_src_ports: list[int] = Field(default_factory=list)
    top_dst_ports: list[int] = Field(default_factory=list)
    simulation_mode: bool = False


class DetectorResult(BaseModel):
    """Output produced by an individual detection engine."""

    detector: str
    score: float = Field(ge=0.0, le=100.0)
    confidence: float = Field(ge=0.0, le=1.0)
    attack_type: str
    triggered: bool
    reasons: list[str] = Field(default_factory=list)
    details: dict[str, Any] = Field(default_factory=dict)


class ThreatEvent(BaseModel):
    """Unified threat classification and risk scoring event."""

    event_id: str
    timestamp: str
    attack_type: str
    confidence: float = Field(ge=0.0, le=1.0)
    risk_score: float = Field(ge=0.0, le=100.0)
    risk_level: str
    source_ip: str | None = None
    protocol: str
    pps: float = Field(ge=0.0)
    status: str  # NORMAL, SUSPICIOUS, CONFIRMED_ATTACK
    explanation: str
    duration_seconds: float = Field(default=0.0, ge=0.0)
    distributed_attack: bool = False
    unique_sources: int = Field(default=0, ge=0)
    detector_contributions: dict[str, float] = Field(default_factory=dict)
    deduplicated: bool = False
    simulation_mode: bool = False
