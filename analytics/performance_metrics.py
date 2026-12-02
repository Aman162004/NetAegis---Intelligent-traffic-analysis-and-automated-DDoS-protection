"""System, Guardian, detection, and mitigation performance metrics."""

from __future__ import annotations

import math
from typing import Any

from storage.database import DatabaseManager
from storage.guardian_repository import GuardianRepository


class PerformanceMetrics:
    """Computes latency percentiles, DAI averages/peaks, and resource utilization stats."""

    def __init__(self, db: DatabaseManager, guardian_repo: GuardianRepository) -> None:
        self.db = db
        self.guardian_repo = guardian_repo
        self._detection_latencies_ms: list[float] = []
        self._mitigation_latencies_ms: list[float] = []
        self._last_labeled_eval: dict[str, Any] | None = None

    def record_latencies(
        self, detection_ms: float | None = None, mitigation_ms: float | None = None
    ) -> None:
        if detection_ms is not None:
            self._detection_latencies_ms.append(float(detection_ms))
            if len(self._detection_latencies_ms) > 2000:
                self._detection_latencies_ms = self._detection_latencies_ms[-2000:]
        if mitigation_ms is not None:
            self._mitigation_latencies_ms.append(float(mitigation_ms))
            if len(self._mitigation_latencies_ms) > 2000:
                self._mitigation_latencies_ms = self._mitigation_latencies_ms[-2000:]

    def set_labeled_evaluation(self, metrics: dict[str, Any]) -> None:
        self._last_labeled_eval = metrics

    @staticmethod
    def percentile(values: list[float], pct: float) -> float:
        if not values:
            return 0.0
        ordered = sorted(values)
        idx = min(len(ordered) - 1, max(0, math.ceil((pct / 100.0) * len(ordered)) - 1))
        return round(ordered[idx], 3)

    def summary(self) -> dict[str, Any]:
        g_stats = self.guardian_repo.get_summary_stats()
        sys_row = self.db.fetch_one(
            """
            SELECT
                COALESCE(AVG(cpu_usage), 0.0) AS avg_cpu,
                COALESCE(AVG(memory_usage), 0.0) AS avg_memory,
                COALESCE(AVG(processing_latency), 0.0) AS avg_latency,
                COALESCE(MAX(queue_size), 0) AS max_queue_size
            FROM system_metrics
            """
        ) or {}

        latencies = self.db.fetch_one("""
            SELECT AVG(detection_latency_ms) AS detection, AVG(mitigation_latency_ms) AS mitigation
            FROM traffic_metrics
        """) or {}
        labeled = self.db.fetch_one("""
            SELECT SUM(windows_evaluated) AS samples, SUM(correctly_classified) AS correct,
                   SUM(CASE WHEN ground_truth_attack=0 THEN windows_evaluated ELSE 0 END) AS negative,
                   SUM(false_positives) AS false_positive
            FROM experiment_results WHERE windows_evaluated IS NOT NULL AND ground_truth_attack IS NOT NULL
        """) or {}
        evaluation = None
        if labeled.get("samples"):
            evaluation = {
                "labeled_evaluation": True,
                "source": "simulation",
                "samples": labeled["samples"],
                "accuracy_percent": round(100 * labeled["correct"] / labeled["samples"], 2),
                "false_positive_percent": (
                    round(100 * labeled["false_positive"] / labeled["negative"], 2)
                    if labeled["negative"] else None
                ),
            }
        avg_det = latencies.get("detection")
        avg_mit = latencies.get("mitigation")

        return {
            "avg_detection_latency_ms": round(avg_det, 3) if avg_det is not None else None,
            "p95_detection_latency_ms": self.percentile(self._detection_latencies_ms, 95.0),
            "avg_mitigation_latency_ms": round(avg_mit, 3) if avg_mit is not None else None,
            "avg_dai": g_stats["avg_dai"],
            "max_dai": g_stats["max_dai"],
            "guardian_state_distribution": g_stats["state_distribution"],
            "avg_cpu_percent": round(float(sys_row.get("avg_cpu") or 0.0), 2),
            "avg_memory_percent": round(float(sys_row.get("avg_memory") or 0.0), 2),
            "max_queue_size": int(sys_row.get("max_queue_size") or 0),
            "labeled_evaluation": self._last_labeled_eval
            or evaluation
            or {
                "labeled_evaluation": False,
                "status": "Precision/recall require labeled evaluation data; not computed on unlabeled live traffic.",
            },
        }
