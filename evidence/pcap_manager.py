"""Bounded PCAP capture manager with concurrency limits, storage quotas, and retention."""

from __future__ import annotations

import shutil
import struct
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path
from threading import RLock, Timer
from ipaddress import ip_address
from typing import Any

from config.logging_config import get_logger

logger = get_logger("evidence.pcap_manager")


class PcapManager:
    """Safely manages optional bounded packet captures without starting unbounded tcpdump jobs."""

    def __init__(
        self,
        pcap_dir: Path | str,
        enabled: bool = False,
        max_storage_mb: float = 500.0,
        max_concurrent: int = 1,
        default_duration_seconds: int = 5,
        default_max_packets: int = 200,
        retention_files: int = 25,
    ) -> None:
        self.pcap_dir = Path(pcap_dir)
        self.pcap_dir.mkdir(parents=True, exist_ok=True)
        self.enabled = enabled
        self.max_storage_mb = max_storage_mb
        self.max_concurrent = max_concurrent
        self.default_duration_seconds = default_duration_seconds
        self.default_max_packets = default_max_packets
        self.retention_files = retention_files

        self._lock = RLock()
        self._active_processes: dict[str, tuple[subprocess.Popen[Any], Timer]] = {}
        self._records: dict[str, dict[str, Any]] = {}
        self._last_capture_by_key: dict[str, float] = {}

    def storage_usage_mb(self) -> float:
        total = sum(p.stat().st_size for p in self.pcap_dir.glob("*.pcap*") if p.is_file())
        return round(total / (1024 * 1024), 4)

    def _reap_finished(self) -> None:
        for incident_id, (process, timer) in tuple(self._active_processes.items()):
            if process.poll() is None:
                continue
            timer.cancel()
            self._active_processes.pop(incident_id)
            record = self._records[incident_id]
            path = self.completed_path(record)
            record["status"] = "CAPTURE_AVAILABLE" if path else "CAPTURE_FAILED"
            if not path:
                record["file"] = None

    def capture_active(self, incident_id: str | None) -> bool:
        with self._lock:
            capture = self._active_processes.get(incident_id or "")
            return bool(capture and capture[0].poll() is None)

    def completed_path(self, record: dict[str, Any]) -> Path | None:
        if not record.get("file"):
            return None
        with self._lock:
            active = self._active_processes.get(record.get("incident_id"))
            if active and active[0].poll() is None:
                return None
        path = Path(record["file"]).resolve()
        if not path.is_relative_to(self.pcap_dir.resolve()) or path.suffix != ".pcap":
            return None
        try:
            with path.open("rb") as handle:
                header = handle.read(40)
                orders = {
                    b"\xd4\xc3\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">",
                    b"\x4d\x3c\xb2\xa1": "<", b"\xa1\xb2\x3c\x4d": ">",
                }
                order = orders.get(header[:4])
                if order and len(header) == 40:
                    captured_bytes = struct.unpack_from(f"{order}I", header, 32)[0]
                    handle.seek(0, 2)
                    if captured_bytes and handle.tell() >= 40 + captured_bytes:
                        return path
        except OSError:
            pass
        return None

    def maintain(self) -> None:
        with self._lock:
            self._reap_finished()
            self.cleanup_retention()

    def cleanup_retention(self) -> list[str]:
        """Remove oldest PCAP artifacts if file count or storage quota is exceeded."""
        removed: list[str] = []
        files = sorted(
            [p for p in self.pcap_dir.glob("*.pcap") if p.is_file() and
             all(self._records[key]["file"] != str(p) for key in self._active_processes)],
            key=lambda p: p.stat().st_mtime,
        )
        while len(files) > self.retention_files or (
            files and self.storage_usage_mb() > self.max_storage_mb
        ):
            oldest = files.pop(0)
            try:
                oldest.unlink()
                removed.append(oldest.name)
            except OSError:
                break
        return removed

    def request_capture(
        self,
        incident_id: str,
        guardian_state: str,
        interface: str = "any",
        source_ip: str | None = None,
        cooldown_seconds: int = 30,
    ) -> dict[str, Any]:
        """Start a bounded capture when enabled, permitted by Guardian, and within quotas."""
        dedup_key = source_ip or incident_id
        now = time.time()

        with self._lock:
            self._reap_finished()
            self.cleanup_retention()
            last_ts = self._last_capture_by_key.get(dedup_key)
            if last_ts is not None and (now - last_ts) < cooldown_seconds:
                return {
                    "status": "DEDUPLICATED_SKIPPED",
                    "incident_id": incident_id,
                    "file": None,
                    "detail": "Skipped duplicate PCAP capture within cooldown window",
                }

            if guardian_state in {"GUARDED", "EMERGENCY"}:
                return {
                    "status": "SUPPRESSED_BY_GUARDIAN",
                    "incident_id": incident_id,
                    "file": None,
                    "detail": f"PCAP capture suppressed in Guardian state {guardian_state}",
                }

            if not self.enabled:
                return {
                    "status": "DISABLED_METADATA_ONLY",
                    "incident_id": incident_id,
                    "file": None,
                    "detail": "PCAP capture disabled by configuration (PCAP_ENABLED=false)",
                }

            if self.storage_usage_mb() >= self.max_storage_mb:
                return {
                    "status": "QUOTA_EXCEEDED",
                    "incident_id": incident_id,
                    "file": None,
                    "detail": "PCAP storage quota exceeded",
                }

            if len(self._active_processes) >= self.max_concurrent:
                return {
                    "status": "CONCURRENCY_LIMIT_REACHED",
                    "incident_id": incident_id,
                    "file": None,
                    "detail": "Max concurrent PCAP capture processes active",
                }

            if shutil.which("tcpdump") is None:
                return {
                    "status": "UNAVAILABLE",
                    "incident_id": incident_id,
                    "file": None,
                    "detail": "tcpdump binary not found",
                }

            filename = f"incident_{incident_id[:16]}_{int(now)}.pcap"
            out_path = self.pcap_dir / filename
            cmd = [
                "tcpdump",
                "-i",
                "any" if interface in ("auto", "") else interface,
                "-c",
                str(self.default_max_packets),
                "-G",
                str(self.default_duration_seconds),
                "-W",
                "1",
                "-w",
                str(out_path),
            ]
            if source_ip:
                try:
                    cmd.extend(["src", "host", str(ip_address(source_ip))])
                except ValueError:
                    return {"status": "INVALID_SOURCE", "file": None}
            try:
                proc = subprocess.Popen(
                    cmd,
                    shell=False,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                timer = Timer(self.default_duration_seconds + 1, self._stop_process, args=(proc,))
                timer.daemon = True
                self._active_processes[incident_id] = (proc, timer)
                timer.start()
                self._last_capture_by_key[dedup_key] = now
                record = {
                    "status": "CAPTURE_STARTED",
                    "incident_id": incident_id,
                    "file": str(out_path),
                    "pid": proc.pid,
                    "max_packets": self.default_max_packets,
                    "duration_seconds": self.default_duration_seconds,
                    "started_at": datetime.now(timezone.utc).isoformat(),
                }
                self._records[incident_id] = record
                if len(self._records) > self.retention_files * 2:
                    stale = next((key for key in self._records if key not in self._active_processes), None)
                    if stale is not None:
                        self._records.pop(stale)
                self._last_capture_by_key = {
                    key: value for key, value in self._last_capture_by_key.items() if now - value < cooldown_seconds
                }
                return record
            except Exception as exc:
                logger.warning("Failed to start bounded tcpdump capture: %s", exc)
                return {
                    "status": "CAPTURE_FAILED",
                    "incident_id": incident_id,
                    "file": None,
                    "detail": str(exc),
                }

    def get_status(self) -> dict[str, Any]:
        with self._lock:
            self._reap_finished()
            return {
                "enabled": self.enabled,
                "active_captures": len(self._active_processes),
                "max_concurrent": self.max_concurrent,
                "storage_mb": self.storage_usage_mb(),
                "max_storage_mb": self.max_storage_mb,
                "tracked_records": len(self._records),
            }

    @staticmethod
    def _stop_process(process: subprocess.Popen[Any]) -> None:
        if process.poll() is not None:
            return
        process.terminate()
        try:
            process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()

    def shutdown(self) -> None:
        with self._lock:
            for process, timer in self._active_processes.values():
                timer.cancel()
                self._stop_process(process)
            self._reap_finished()
