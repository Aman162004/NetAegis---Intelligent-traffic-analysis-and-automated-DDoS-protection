"""SQLite database initialization, transaction management, and retention for NetAegis."""

from __future__ import annotations

import asyncio
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from threading import Lock
from typing import Any, Iterator, Sequence

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL UNIQUE,
    timestamp TEXT NOT NULL,
    attack_type TEXT NOT NULL,
    risk_score REAL NOT NULL,
    confidence REAL NOT NULL,
    source_ip TEXT,
    protocol TEXT,
    status TEXT NOT NULL,
    simulation_mode INTEGER NOT NULL DEFAULT 0,
    details_json TEXT
);

CREATE TABLE IF NOT EXISTS traffic_metrics (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    pps REAL NOT NULL,
    bandwidth REAL NOT NULL,
    tcp_count INTEGER NOT NULL,
    udp_count INTEGER NOT NULL,
    icmp_count INTEGER NOT NULL,
    unique_sources INTEGER NOT NULL,
    entropy REAL NOT NULL,
    simulation_mode INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS guardian_metrics (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    guardian_state TEXT NOT NULL,
    dai_score REAL NOT NULL,
    cpu_usage REAL NOT NULL,
    memory_usage REAL NOT NULL,
    queue_pressure REAL NOT NULL,
    alert_pressure REAL NOT NULL,
    firewall_pressure REAL NOT NULL,
    evidence_pressure REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS mitigation_actions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id TEXT,
    timestamp TEXT NOT NULL,
    action TEXT NOT NULL,
    target_ip TEXT,
    mode TEXT NOT NULL,
    result TEXT NOT NULL,
    duration_seconds INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS audit_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    event_type TEXT NOT NULL,
    description TEXT NOT NULL,
    severity TEXT NOT NULL,
    details TEXT
);

CREATE TABLE IF NOT EXISTS system_metrics (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    cpu_usage REAL NOT NULL,
    memory_usage REAL NOT NULL,
    disk_usage REAL NOT NULL,
    queue_size INTEGER NOT NULL,
    processing_latency REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS guardian_decisions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    previous_state TEXT NOT NULL,
    current_state TEXT NOT NULL,
    decision TEXT NOT NULL,
    dai_score REAL NOT NULL,
    reason TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS recovery_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    from_state TEXT NOT NULL,
    to_state TEXT NOT NULL,
    dai_score REAL NOT NULL,
    restoration_factor REAL NOT NULL,
    reason TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS experiment_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    scenario TEXT NOT NULL,
    total_generated_events INTEGER NOT NULL,
    detected_events INTEGER NOT NULL,
    correctly_classified INTEGER NOT NULL,
    false_positives INTEGER NOT NULL,
    avg_detection_latency_ms REAL NOT NULL,
    avg_mitigation_latency_ms REAL NOT NULL,
    cpu_usage REAL NOT NULL,
    memory_usage REAL NOT NULL,
    final_guardian_state TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_incidents_ts ON incidents (timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_incidents_attack_type ON incidents (attack_type);
CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents (status);
CREATE INDEX IF NOT EXISTS idx_traffic_metrics_ts ON traffic_metrics (timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_guardian_metrics_ts ON guardian_metrics (timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_mitigation_actions_ts ON mitigation_actions (timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_mitigation_actions_incident ON mitigation_actions (incident_id);
CREATE INDEX IF NOT EXISTS idx_audit_events_ts ON audit_events (timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_system_metrics_ts ON system_metrics (timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_guardian_decisions_ts ON guardian_decisions (timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_recovery_events_ts ON recovery_events (timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_experiment_results_ts ON experiment_results (timestamp DESC);
"""


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat()


class DatabaseManager:
    """Thread-safe SQLite manager with async off-thread helpers."""

    def __init__(self, db_path: Path | str) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = Lock()
        self.initialize()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=30.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        """Provide a serialized transactional connection."""
        with self._lock:
            conn = self._connect()
            try:
                yield conn
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()

    def initialize(self) -> None:
        """Create required tables and indexes if absent."""
        with self.transaction() as conn:
            conn.executescript(SCHEMA_SQL)
            conn.execute("BEGIN IMMEDIATE")
            additions = {
                "incidents": {"started_at": "TEXT", "ended_at": "TEXT"},
                "traffic_metrics": {
                    "normal_pps": "REAL", "syn_count": "INTEGER", "anomaly_count": "INTEGER",
                    "mitigation_count": "INTEGER", "detection_latency_ms": "REAL",
                    "mitigation_latency_ms": "REAL",
                },
                "experiment_results": {"windows_evaluated": "INTEGER", "ground_truth_attack": "INTEGER"},
            }
            for table, columns in additions.items():
                existing = {row["name"] for row in conn.execute(f"PRAGMA table_info({table})")}
                for name, kind in columns.items():
                    if name not in existing:
                        conn.execute(f"ALTER TABLE {table} ADD COLUMN {name} {kind}")

    def execute(self, sql: str, params: Sequence[Any] = ()) -> int:
        """Execute a parameterized write statement and return lastrowid."""
        with self.transaction() as conn:
            cursor = conn.execute(sql, params)
            return int(cursor.lastrowid or 0)

    def fetch_all(self, sql: str, params: Sequence[Any] = ()) -> list[dict[str, Any]]:
        """Execute a parameterized SELECT query and return rows as dicts."""
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(sql, params).fetchall()
                return [dict(row) for row in rows]
            finally:
                conn.close()

    def fetch_one(self, sql: str, params: Sequence[Any] = ()) -> dict[str, Any] | None:
        """Execute a parameterized SELECT query and return one row or None."""
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(sql, params).fetchone()
                return dict(row) if row is not None else None
            finally:
                conn.close()

    async def execute_async(self, sql: str, params: Sequence[Any] = ()) -> int:
        return await asyncio.to_thread(self.execute, sql, params)

    async def fetch_all_async(
        self, sql: str, params: Sequence[Any] = ()
    ) -> list[dict[str, Any]]:
        return await asyncio.to_thread(self.fetch_all, sql, params)

    async def fetch_one_async(
        self, sql: str, params: Sequence[Any] = ()
    ) -> dict[str, Any] | None:
        return await asyncio.to_thread(self.fetch_one, sql, params)

    def cleanup_older_than(self, days: int = 30) -> dict[str, int]:
        """Delete records older than the configured retention period."""
        if days <= 0:
            raise ValueError("Retention days must be positive")
        cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
        tables = (
            "incidents",
            "traffic_metrics",
            "guardian_metrics",
            "mitigation_actions",
            "audit_events",
            "system_metrics",
            "guardian_decisions",
            "recovery_events",
            "experiment_results",
        )
        deleted: dict[str, int] = {}
        with self.transaction() as conn:
            for table in tables:
                cursor = conn.execute(
                    f"DELETE FROM {table} WHERE timestamp < ?", (cutoff,)
                )
                deleted[table] = int(cursor.rowcount)
        return deleted

    def health_check(self) -> bool:
        """Return True if database accepts a lightweight query."""
        row = self.fetch_one("SELECT 1 AS ok")
        return bool(row and row.get("ok") == 1)
