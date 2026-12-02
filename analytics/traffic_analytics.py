"""Traffic time-series analytics for PPS, bandwidth, and source diversity."""

from __future__ import annotations

from typing import Any

from storage.traffic_repository import TrafficRepository


class TrafficAnalytics:
    """Computes traffic rate, bandwidth, and source diversity summaries."""

    def __init__(self, traffic_repo: TrafficRepository) -> None:
        self.traffic_repo = traffic_repo

    def summary(self, limit: int = 100) -> dict[str, Any]:
        history = self.traffic_repo.get_traffic_history(limit=limit)
        if not history:
            return {
                "samples": 0,
                "avg_pps": 0.0,
                "peak_pps": 0.0,
                "avg_bandwidth": 0.0,
                "peak_bandwidth": 0.0,
                "avg_unique_sources": 0.0,
                "avg_entropy": 0.0,
                "series": [],
                "contains_simulation_data": False,
            }

        pps_vals = [float(r["pps"]) for r in history]
        bw_vals = [float(r["bandwidth"]) for r in history]
        src_vals = [int(r["unique_sources"]) for r in history]
        ent_vals = [float(r["entropy"]) for r in history]

        return {
            "samples": len(history),
            "avg_pps": round(sum(pps_vals) / len(pps_vals), 2),
            "peak_pps": round(max(pps_vals), 2),
            "avg_bandwidth": round(sum(bw_vals) / len(bw_vals), 2),
            "peak_bandwidth": round(max(bw_vals), 2),
            "avg_unique_sources": round(sum(src_vals) / len(src_vals), 2),
            "avg_entropy": round(sum(ent_vals) / len(ent_vals), 4),
            "contains_simulation_data": any(bool(r.get("simulation_mode")) for r in history),
            "series": [
                {
                    "timestamp": r["timestamp"],
                    "pps": r["pps"],
                    "bandwidth": r["bandwidth"],
                    "unique_sources": r["unique_sources"],
                    "entropy": r["entropy"],
                    "simulation_mode": bool(r.get("simulation_mode")),
                }
                for r in history
            ],
        }
