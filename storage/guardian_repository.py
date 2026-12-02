"""SQLite repository for Reflexive Defense Guardian metrics, decisions, recovery, and experiments."""

from __future__ import annotations

from typing import Any

from storage.database import DatabaseManager, utc_now_iso


class GuardianRepository:
    """Persists and retrieves Guardian state, DAI score, decisions, recovery, and experiments."""

    def __init__(self, db: DatabaseManager) -> None:
        self.db = db

    def record_guardian_metric(
        self,
        guardian_state: str,
        dai_score: float,
        cpu_usage: float,
        memory_usage: float,
        queue_pressure: float,
        alert_pressure: float,
        firewall_pressure: float,
        evidence_pressure: float,
        timestamp: str | None = None,
    ) -> int:
        return self.db.execute(
            """
            INSERT INTO guardian_metrics (
                timestamp, guardian_state, dai_score, cpu_usage, memory_usage,
                queue_pressure, alert_pressure, firewall_pressure, evidence_pressure
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                timestamp or utc_now_iso(),
                guardian_state,
                float(dai_score),
                float(cpu_usage),
                float(memory_usage),
                float(queue_pressure),
                float(alert_pressure),
                float(firewall_pressure),
                float(evidence_pressure),
            ),
        )

    def record_decision(
        self,
        previous_state: str,
        current_state: str,
        decision: str,
        dai_score: float,
        reason: str,
        timestamp: str | None = None,
    ) -> int:
        return self.db.execute(
            """
            INSERT INTO guardian_decisions (
                timestamp, previous_state, current_state, decision, dai_score, reason
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                timestamp or utc_now_iso(),
                previous_state,
                current_state,
                decision,
                float(dai_score),
                reason,
            ),
        )

    def list_decisions(self, limit: int = 50) -> list[dict[str, Any]]:
        rows = self.db.fetch_all(
            """
            SELECT id, timestamp, previous_state, current_state, decision, dai_score, reason
            FROM guardian_decisions
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        )
        return list(reversed(rows))

    def record_recovery_event(
        self,
        from_state: str,
        to_state: str,
        dai_score: float,
        restoration_factor: float,
        reason: str,
        timestamp: str | None = None,
    ) -> int:
        return self.db.execute(
            """
            INSERT INTO recovery_events (
                timestamp, from_state, to_state, dai_score, restoration_factor, reason
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                timestamp or utc_now_iso(),
                from_state,
                to_state,
                float(dai_score),
                float(restoration_factor),
                reason,
            ),
        )

    def list_recovery_events(self, limit: int = 50) -> list[dict[str, Any]]:
        return self.db.fetch_all(
            """
            SELECT id, timestamp, from_state, to_state, dai_score, restoration_factor, reason
            FROM recovery_events
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        )

    def record_experiment_result(self, summary: dict[str, Any]) -> int:
        return self.db.execute(
            """
            INSERT INTO experiment_results (
                timestamp, scenario, total_generated_events, detected_events,
                correctly_classified, false_positives, avg_detection_latency_ms,
                avg_mitigation_latency_ms, cpu_usage, memory_usage, final_guardian_state,
                windows_evaluated, ground_truth_attack
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                summary.get("timestamp") or utc_now_iso(),
                str(summary.get("scenario", "unknown")),
                int(summary.get("total_generated_events", 0)),
                int(summary.get("detected_events", 0)),
                int(summary.get("correctly_classified", 0)),
                int(summary.get("false_positives", 0)),
                float(summary.get("avg_detection_latency_ms", 0.0)),
                float(summary.get("avg_mitigation_latency_ms", 0.0)),
                float(summary.get("cpu_usage", 0.0)),
                float(summary.get("memory_usage", 0.0)),
                str(summary.get("final_guardian_state", "NORMAL")),
                summary.get("windows_evaluated"),
                int(summary["ground_truth_attack"]) if "ground_truth_attack" in summary else None,
            ),
        )

    def list_experiment_results(self, limit: int = 25) -> list[dict[str, Any]]:
        return self.db.fetch_all(
            """
            SELECT id, timestamp, scenario, total_generated_events, detected_events,
                   correctly_classified, false_positives, avg_detection_latency_ms,
                   avg_mitigation_latency_ms, cpu_usage, memory_usage, final_guardian_state, windows_evaluated, ground_truth_attack
            FROM experiment_results
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        )

    def get_history(self, limit: int = 100) -> list[dict[str, Any]]:
        rows = self.db.fetch_all(
            """
            SELECT id, timestamp, guardian_state, dai_score, cpu_usage, memory_usage,
                   queue_pressure, alert_pressure, firewall_pressure, evidence_pressure
            FROM guardian_metrics
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        )
        return list(reversed(rows))

    def get_summary_stats(self) -> dict[str, Any]:
        row = self.db.fetch_one(
            """
            SELECT COUNT(*) AS samples,
                   COALESCE(AVG(dai_score), 0.0) AS avg_dai,
                   COALESCE(MAX(dai_score), 0.0) AS max_dai,
                   COALESCE(AVG(cpu_usage), 0.0) AS avg_cpu,
                   COALESCE(AVG(memory_usage), 0.0) AS avg_memory
            FROM guardian_metrics
            """
        )
        states = self.db.fetch_all(
            """
            SELECT guardian_state, COUNT(*) AS count
            FROM guardian_metrics
            GROUP BY guardian_state
            """
        )
        return {
            "samples": int(row["samples"]) if row else 0,
            "avg_dai": round(float(row["avg_dai"]), 2) if row else 0.0,
            "max_dai": round(float(row["max_dai"]), 2) if row else 0.0,
            "avg_cpu": round(float(row["avg_cpu"]), 2) if row else 0.0,
            "avg_memory": round(float(row["avg_memory"]), 2) if row else 0.0,
            "state_distribution": {r["guardian_state"]: int(r["count"]) for r in states},
        }
