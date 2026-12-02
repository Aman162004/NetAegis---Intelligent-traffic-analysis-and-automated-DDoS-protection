"""SQLite repository for traffic metrics and system metrics."""

from __future__ import annotations

from typing import Any

from storage.database import DatabaseManager, utc_now_iso


class TrafficRepository:
    """Persists and queries rolling traffic statistics and system utilization metrics."""

    def __init__(self, db: DatabaseManager) -> None:
        self.db = db

    def record_traffic(
        self,
        pps: float,
        bandwidth: float,
        tcp_count: int,
        udp_count: int,
        icmp_count: int,
        unique_sources: int,
        entropy: float,
        simulation_mode: bool = False,
        timestamp: str | None = None,
        *,
        timeline: dict[str, Any] | None = None,
    ) -> int:
        return self.db.execute(
            """
            INSERT INTO traffic_metrics (
                timestamp, pps, bandwidth, tcp_count, udp_count,
                icmp_count, unique_sources, entropy, simulation_mode,
                normal_pps, syn_count, anomaly_count, mitigation_count,
                detection_latency_ms, mitigation_latency_ms
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                timestamp or utc_now_iso(),
                float(pps),
                float(bandwidth),
                int(tcp_count),
                int(udp_count),
                int(icmp_count),
                int(unique_sources),
                float(entropy),
                1 if simulation_mode else 0,
                *((timeline or {}).get(key) for key in (
                    "normal_pps", "syn_count", "anomaly_count", "mitigation_count",
                    "detection_latency_ms", "mitigation_latency_ms",
                )),
            ),
        )

    def get_latest_traffic(self) -> dict[str, Any] | None:
        row = self.db.fetch_one(
            """
            SELECT id, timestamp, pps, bandwidth, tcp_count, udp_count,
                   icmp_count, unique_sources, entropy, simulation_mode,
                   normal_pps, syn_count, anomaly_count, mitigation_count
            FROM traffic_metrics
            ORDER BY id DESC
            LIMIT 1
            """
        )
        if row:
            row["simulation_mode"] = bool(row.get("simulation_mode", 0))
        return row

    def get_traffic_history(
        self,
        limit: int = 100,
        before: str | None = None,
    ) -> list[dict[str, Any]]:
        rows = self.db.fetch_all(
            """
            SELECT id, timestamp, pps, bandwidth, tcp_count, udp_count,
                   icmp_count, unique_sources, entropy, simulation_mode,
                   normal_pps, syn_count, anomaly_count, mitigation_count
            FROM traffic_metrics
            WHERE (? IS NULL OR timestamp <= ?)
            ORDER BY id DESC
            LIMIT ?
            """,
            (before, before, limit),
        )
        for row in rows:
            row["simulation_mode"] = bool(row.get("simulation_mode", 0))
        return list(reversed(rows))

    def record_system_metrics(
        self,
        cpu_usage: float,
        memory_usage: float,
        disk_usage: float,
        queue_size: int,
        processing_latency: float,
        timestamp: str | None = None,
    ) -> int:
        return self.db.execute(
            """
            INSERT INTO system_metrics (
                timestamp, cpu_usage, memory_usage, disk_usage, queue_size, processing_latency
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                timestamp or utc_now_iso(),
                float(cpu_usage),
                float(memory_usage),
                float(disk_usage),
                int(queue_size),
                float(processing_latency),
            ),
        )

    def get_system_history(self, limit: int = 100) -> list[dict[str, Any]]:
        rows = self.db.fetch_all(
            """
            SELECT id, timestamp, cpu_usage, memory_usage, disk_usage, queue_size, processing_latency
            FROM system_metrics
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        )
        return list(reversed(rows))
