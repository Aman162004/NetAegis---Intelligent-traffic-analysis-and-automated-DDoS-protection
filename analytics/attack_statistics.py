"""Attack statistics and labeled-ground-truth detection evaluation metrics."""

from __future__ import annotations

from typing import Any

from storage.database import DatabaseManager


class AttackStatistics:
    """Computes incident distributions, mitigation outcomes, and labeled evaluation scores."""

    def __init__(self, db: DatabaseManager) -> None:
        self.db = db

    def summary(self) -> dict[str, Any]:
        inc_counts = self.db.fetch_one(
            """
            SELECT
                COUNT(*) AS total_events,
                SUM(CASE WHEN status = 'CONFIRMED_ATTACK' THEN 1 ELSE 0 END) AS confirmed_incidents,
                SUM(CASE WHEN status = 'SUSPICIOUS' THEN 1 ELSE 0 END) AS suspicious_events,
                SUM(CASE WHEN simulation_mode = 1 THEN 1 ELSE 0 END) AS simulated_events
            FROM incidents
            """
        ) or {}

        mit_counts = self.db.fetch_one(
            """
            SELECT
                COUNT(*) AS total_mitigations,
                SUM(CASE WHEN result IN ('SUCCESS', 'DRY_RUN_APPLIED') THEN 1 ELSE 0 END) AS successful_mitigations,
                SUM(CASE WHEN mode='live' AND action IN ('TEMPORARY_BLOCK','EXTEND_BLOCK','FAILED') THEN 1 ELSE 0 END) AS live_attempts,
                SUM(CASE WHEN mode='live' AND action IN ('TEMPORARY_BLOCK','EXTEND_BLOCK') AND result='SUCCESS' THEN 1 ELSE 0 END) AS live_success
            FROM mitigation_actions
            """
        ) or {}

        attack_dist = self.db.fetch_all(
            """
            SELECT attack_type, COUNT(*) AS count
            FROM incidents
            GROUP BY attack_type
            ORDER BY count DESC
            """
        )

        total_mit = int(mit_counts.get("total_mitigations") or 0)
        succ_mit = int(mit_counts.get("successful_mitigations") or 0)

        protocols = self.db.fetch_all("SELECT protocol AS name, COUNT(*) AS count FROM incidents GROUP BY protocol")
        severities = self.db.fetch_all(
            """SELECT CASE WHEN json_valid(details_json) THEN json_extract(details_json, '$.risk_level') END AS name,
               COUNT(*) AS count FROM incidents GROUP BY name"""
        )
        live_attempts = mit_counts.get("live_attempts") or 0
        return {
            "protocol_distribution": {row["name"] or "Unavailable": row["count"] for row in protocols},
            "severity_distribution": {row["name"] or "Unavailable": row["count"] for row in severities},
            "verified_live_success_rate": round(100 * mit_counts["live_success"] / live_attempts, 2) if live_attempts else None,
            "total_detected_incidents": int(inc_counts.get("confirmed_incidents") or 0),
            "total_suspicious_events": int(inc_counts.get("suspicious_events") or 0),
            "total_incident_records": int(inc_counts.get("total_events") or 0),
            "simulated_incident_records": int(inc_counts.get("simulated_events") or 0),
            "total_mitigations": total_mit,
            "successful_mitigations": succ_mit,
            "mitigation_success_rate": round((succ_mit / total_mit) * 100.0, 2) if total_mit > 0 else 0.0,
            "attack_distribution": {r["attack_type"]: int(r["count"]) for r in attack_dist},
        }

    @staticmethod
    def evaluate_labeled(
        y_true: list[bool],
        y_pred: list[bool],
        latencies_ms: list[float] | None = None,
    ) -> dict[str, Any]:
        """Compute precision, recall, F1, FPR, and confusion matrix ONLY on labeled evaluation data."""
        if len(y_true) != len(y_pred) or not y_true:
            raise ValueError("y_true and y_pred must be non-empty and of equal length")

        tp = sum(1 for t, p in zip(y_true, y_pred) if t and p)
        fp = sum(1 for t, p in zip(y_true, y_pred) if not t and p)
        tn = sum(1 for t, p in zip(y_true, y_pred) if not t and not p)
        fn = sum(1 for t, p in zip(y_true, y_pred) if t and not p)

        precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
        recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
        f1 = (2 * precision * recall) / (precision + recall) if (precision + recall) > 0 else 0.0
        fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
        avg_lat = (sum(latencies_ms) / len(latencies_ms)) if latencies_ms else 0.0

        return {
            "labeled_evaluation": True,
            "samples": len(y_true),
            "false_positive_count": fp,
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1_score": round(f1, 4),
            "false_positive_rate": round(fpr, 4),
            "confusion_matrix": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
            "avg_detection_latency_ms": round(avg_lat, 3),
        }
