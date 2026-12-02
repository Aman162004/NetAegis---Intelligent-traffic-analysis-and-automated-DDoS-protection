"""Protocol distribution analytics over stored traffic windows and incidents."""

from __future__ import annotations

from typing import Any

from storage.database import DatabaseManager


class ProtocolAnalytics:
    """Computes TCP/UDP/ICMP packet totals and share percentages."""

    def __init__(self, db: DatabaseManager) -> None:
        self.db = db

    def distribution(self) -> dict[str, Any]:
        row = self.db.fetch_one(
            """
            SELECT
                COALESCE(SUM(tcp_count), 0) AS tcp_total,
                COALESCE(SUM(udp_count), 0) AS udp_total,
                COALESCE(SUM(icmp_count), 0) AS icmp_total
            FROM traffic_metrics
            """
        ) or {}
        tcp = int(row.get("tcp_total") or 0)
        udp = int(row.get("udp_total") or 0)
        icmp = int(row.get("icmp_total") or 0)
        total = tcp + udp + icmp

        return {
            "counts": {"TCP": tcp, "UDP": udp, "ICMP": icmp},
            "percentages": {
                "TCP": round((tcp / total) * 100.0, 2) if total > 0 else 0.0,
                "UDP": round((udp / total) * 100.0, 2) if total > 0 else 0.0,
                "ICMP": round((icmp / total) * 100.0, 2) if total > 0 else 0.0,
            },
            "total_packets": total,
        }
