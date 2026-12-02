"""System resource monitor using psutil with optional explicit synthetic override."""

from __future__ import annotations

import os
import shutil
import time
from pathlib import Path
from typing import Any

import psutil

_PREV_NET_IO: tuple[float, int, int, int, int] | None = None


def get_pcap_storage_mb(pcap_dir: Path | str | None = None) -> float:
    """Measure total PCAP storage footprint in megabytes."""
    if pcap_dir is None:
        return 0.0
    target = Path(pcap_dir)
    if not target.exists():
        return 0.0
    total_bytes = sum(
        p.stat().st_size for p in target.glob("*.pcap*") if p.is_file()
    )
    return round(total_bytes / (1024 * 1024), 4)


def get_network_io_metrics() -> dict[str, Any]:
    """Return host network I/O rates and totals using psutil.net_io_counters()."""
    global _PREV_NET_IO
    now = time.monotonic()
    try:
        counters = psutil.net_io_counters()
    except Exception:
        return {
            "bytes_sent_mb": 0.0,
            "bytes_recv_mb": 0.0,
            "rx_bps": 0.0,
            "tx_bps": 0.0,
            "packets_recv": 0,
            "packets_sent": 0,
        }

    rx_bps = 0.0
    tx_bps = 0.0
    if _PREV_NET_IO is not None:
        prev_t, prev_recv, prev_sent, _, _ = _PREV_NET_IO
        dt = max(now - prev_t, 0.05)
        rx_bps = max(0.0, (counters.bytes_recv - prev_recv) / dt)
        tx_bps = max(0.0, (counters.bytes_sent - prev_sent) / dt)

    _PREV_NET_IO = (
        now,
        counters.bytes_recv,
        counters.bytes_sent,
        counters.packets_recv,
        counters.packets_sent,
    )
    return {
        "bytes_sent_mb": round(counters.bytes_sent / (1024 * 1024), 2),
        "bytes_recv_mb": round(counters.bytes_recv / (1024 * 1024), 2),
        "rx_bps": round(rx_bps, 2),
        "tx_bps": round(tx_bps, 2),
        "packets_recv": int(counters.packets_recv),
        "packets_sent": int(counters.packets_sent),
    }


def get_process_memory_mb() -> float:
    """Return resident set size (RSS) of the current NetAegis Python process in MB."""
    try:
        proc = psutil.Process(os.getpid())
        return round(proc.memory_info().rss / (1024 * 1024), 2)
    except Exception:
        return 0.0


def get_resource_metrics(
    pcap_dir: Path | str | None = None,
    synthetic_override: dict[str, float] | None = None,
) -> dict[str, Any]:
    """Return real psutil CPU/memory/disk/network usage, or clearly flagged synthetic values in simulation."""
    net_io = get_network_io_metrics()
    app_mem_mb = get_process_memory_mb()

    if synthetic_override is not None:
        return {
            "cpu_percent": round(float(synthetic_override.get("cpu_percent", 0.0)), 2),
            "memory_percent": round(float(synthetic_override.get("memory_percent", 0.0)), 2),
            "disk_percent": round(float(synthetic_override.get("disk_percent", 0.0)), 2),
            "pcap_storage_mb": round(float(synthetic_override.get("pcap_storage_mb", 0.0)), 4),
            "app_memory_mb": app_mem_mb,
            "network_io": net_io,
            "gpu_status": "N/A",
            "synthetic": True,
        }

    cpu_usage = psutil.cpu_percent(interval=None)
    memory_usage = psutil.virtual_memory().percent
    disk_target = Path(pcap_dir) if pcap_dir and Path(pcap_dir).exists() else Path("/")
    disk_usage = shutil.disk_usage(disk_target)
    disk_percent = (disk_usage.used / disk_usage.total) * 100.0 if disk_usage.total else 0.0

    return {
        "cpu_percent": round(cpu_usage, 2),
        "memory_percent": round(memory_usage, 2),
        "disk_percent": round(disk_percent, 2),
        "pcap_storage_mb": get_pcap_storage_mb(pcap_dir),
        "app_memory_mb": app_mem_mb,
        "network_io": net_io,
        "gpu_status": "N/A",
        "synthetic": False,
    }
