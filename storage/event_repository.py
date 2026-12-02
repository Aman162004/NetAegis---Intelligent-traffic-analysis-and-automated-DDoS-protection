"""SQLite repositories for incidents, mitigation actions, and audit events."""

from __future__ import annotations

import json
from typing import Any

from storage.database import DatabaseManager, utc_now_iso


class EventRepository:
    """Persists and queries incidents, mitigation actions, and audit events."""

    def __init__(self, db: DatabaseManager) -> None:
        self.db = db

    def upsert_incident(
        self,
        event_id: str,
        timestamp: str,
        attack_type: str,
        risk_score: float,
        confidence: float,
        source_ip: str | None,
        protocol: str,
        status: str,
        simulation_mode: bool = False,
        details: dict[str, Any] | None = None,
    ) -> None:
        details = dict(details or {})
        existing = self.get_incident(event_id)
        if existing:
            prior = existing.get("details") or {}
            prior_evidence = prior.get("evidence") or {}
            if (prior_evidence.get("pcap") or {}).get("file") and not ((details.get("evidence") or {}).get("pcap") or {}).get("file"):
                details["evidence"] = prior_evidence
            for name in ("dai_at_detection", "guardian_state", "guardian_reason"):
                if name in prior:
                    details[name] = prior[name]
        details_json = json.dumps(details, default=str)
        self.db.execute(
            """
            INSERT INTO incidents (
                event_id, timestamp, attack_type, risk_score, confidence, source_ip,
                protocol, status, simulation_mode, details_json, started_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(event_id) DO UPDATE SET
                timestamp=excluded.timestamp, attack_type=excluded.attack_type,
                risk_score=excluded.risk_score, confidence=excluded.confidence,
                source_ip=excluded.source_ip, protocol=excluded.protocol,
                status=excluded.status, simulation_mode=excluded.simulation_mode,
                details_json=excluded.details_json, ended_at=NULL,
                started_at=COALESCE(incidents.started_at, incidents.timestamp)
            """,
            (event_id, timestamp, attack_type, risk_score, confidence, source_ip, protocol,
             status, int(simulation_mode), details_json, timestamp),
        )

    def close_inactive(self, last_seen_cutoff: str) -> None:
        self.db.execute(
            "UPDATE incidents SET ended_at = timestamp WHERE ended_at IS NULL AND timestamp < ?",
            (last_seen_cutoff,),
        )

    def list_incidents(
        self,
        limit: int = 50,
        offset: int = 0,
        attack_type: str | None = None,
        status: str | None = None,
        risk_bounds: tuple[float, float] | None = None,
        blocked: bool = False,
    ) -> dict[str, Any]:
        clauses: list[str] = []
        params: list[Any] = []
        if attack_type:
            clauses.append("attack_type = ?")
            params.append(attack_type)
        if status:
            clauses.append("status = ?")
            params.append(status)

        if risk_bounds:
            clauses.append("risk_score > ? AND risk_score <= ?")
            params.extend(risk_bounds)
        if blocked:
            clauses.append("""EXISTS (SELECT 1 FROM mitigation_actions m WHERE
                m.incident_id = incidents.event_id AND m.action IN ('TEMPORARY_BLOCK','EXTEND_BLOCK')
                AND m.result IN ('SUCCESS','DRY_RUN_APPLIED'))""")
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        total_row = self.db.fetch_one(
            f"SELECT COUNT(*) AS cnt FROM incidents {where_sql}", params
        )
        total = int(total_row["cnt"]) if total_row else 0
        rows = self.db.fetch_all(
            f"""
            SELECT id, event_id, timestamp, attack_type, risk_score, confidence,
                   source_ip, protocol, status, simulation_mode, details_json, started_at, ended_at
            FROM incidents
            {where_sql}
            ORDER BY id DESC
            LIMIT ? OFFSET ?
            """,
            [*params, limit, offset],
        )
        for row in rows:
            raw = row.pop("details_json", None)
            row["simulation_mode"] = bool(row.get("simulation_mode", 0))
            try:
                row["details"] = json.loads(raw) if raw else {}
            except Exception:
                row["details"] = {}
        return {"total": total, "limit": limit, "offset": offset, "items": rows}

    def get_incident(self, incident_id: str) -> dict[str, Any] | None:
        row = self.db.fetch_one(
            """
            SELECT id, event_id, timestamp, attack_type, risk_score, confidence,
                   source_ip, protocol, status, simulation_mode, details_json, started_at, ended_at
            FROM incidents
            WHERE event_id = ? OR CAST(id AS TEXT) = ?
            """,
            (incident_id, incident_id),
        )
        if not row:
            return None
        raw = row.pop("details_json", None)
        row["simulation_mode"] = bool(row.get("simulation_mode", 0))
        try:
            row["details"] = json.loads(raw) if raw else {}
        except Exception:
            row["details"] = {}
        return row

    def record_mitigation(
        self,
        incident_id: str | None,
        action: str,
        target_ip: str | None,
        mode: str,
        result: str,
        duration_seconds: int = 0,
        timestamp: str | None = None,
    ) -> int:
        return self.db.execute(
            """
            INSERT INTO mitigation_actions (
                incident_id, timestamp, action, target_ip, mode, result, duration_seconds
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                incident_id,
                timestamp or utc_now_iso(),
                action,
                target_ip,
                mode,
                result,
                int(duration_seconds),
            ),
        )

    def list_mitigations(
        self, limit: int = 100, incident_id: str | None = None
    ) -> list[dict[str, Any]]:
        if incident_id:
            return self.db.fetch_all(
                """
                SELECT id, incident_id, timestamp, action, target_ip, mode, result, duration_seconds
                FROM mitigation_actions
                WHERE incident_id = ?
                ORDER BY id DESC
                LIMIT ?
                """,
                (incident_id, limit),
            )
        return self.db.fetch_all(
            """
            SELECT id, incident_id, timestamp, action, target_ip, mode, result, duration_seconds
            FROM mitigation_actions
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        )

    def record_audit_event(
        self,
        event_type: str,
        description: str,
        severity: str = "INFO",
        details: dict[str, Any] | None = None,
    ) -> int:
        return self.db.execute(
            """
            INSERT INTO audit_events (timestamp, event_type, description, severity, details)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                utc_now_iso(),
                event_type,
                description,
                severity,
                json.dumps(details or {}, default=str),
            ),
        )

    def list_audit_events(self, limit: int = 100) -> list[dict[str, Any]]:
        return self.db.fetch_all(
            "SELECT id, timestamp, event_type, description, severity, details FROM audit_events ORDER BY id DESC LIMIT ?",
            (limit,),
        )
