"""Shared helpers for offline, isolated validation."""
from __future__ import annotations

import csv
import json
import logging
from pathlib import Path

import yaml

from config.settings import Settings

ROOT = Path(__file__).resolve().parents[1]
ARTIFACTS = ROOT / "artifacts"


def settings_for(directory: Path, **overrides) -> Settings:
    """Build settings from checked-in policies without using deployment paths or secrets."""
    options = {
        "thresholds": yaml.safe_load((ROOT / "config/thresholds.yaml").read_text()),
        "firewall_rules": yaml.safe_load((ROOT / "config/firewall_rules.yaml").read_text()),
        "database_path": directory / "test.db",
        "logs_dir": directory / "logs",
        "pcap_dir": directory / "pcap",
        "reports_dir": directory / "reports",
        "packet_capture_enabled": False,
        "pcap_enabled": False,
        "firewall_mode": "dry_run",
        "log_level": "WARNING",
    }
    return Settings(**(options | overrides))


def close_validation_logs() -> None:
    logger = logging.getLogger("netaegis")
    for handler in tuple(logger.handlers):
        logger.removeHandler(handler)
        handler.close()


def write_csv(path: Path, rows: list[dict], fields: list[str] | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    columns = fields or list(dict.fromkeys(key for row in rows for key in row))
    with path.open("w", newline="") as out:
        writer = csv.DictWriter(out, columns)
        writer.writeheader()
        writer.writerows(rows)


def write_json(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True, default=str) + "\n")
