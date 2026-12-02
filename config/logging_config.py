"""Structured logging configuration with secret redaction for NetAegis."""

from __future__ import annotations

import json
import logging
import re
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any

_SECRET_PATTERN = re.compile(
    r"(?i)(hmac_secret|secret|token|password|api_key|webhook_url)\s*[:=]\s*([^\s,;]+)"
)


class RedactingJsonFormatter(logging.Formatter):
    """JSON log formatter that masks sensitive values."""

    def format(self, record: logging.LogRecord) -> str:
        message = _SECRET_PATTERN.sub(r"\1=[REDACTED]", record.getMessage())
        payload: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": message,
        }
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload, default=str)


def configure_logging(log_level: str = "INFO", logs_dir: Path | None = None) -> logging.Logger:
    """Configure root NetAegis logger with console and rotating file output."""
    root = logging.getLogger("netaegis")
    root.setLevel(getattr(logging, log_level.upper(), logging.INFO))
    if root.handlers:
        return root

    formatter = RedactingJsonFormatter()
    stream_handler = logging.StreamHandler()
    stream_handler.setFormatter(formatter)
    root.addHandler(stream_handler)

    if logs_dir is not None:
        logs_dir.mkdir(parents=True, exist_ok=True)
        file_handler = RotatingFileHandler(
            logs_dir / "netaegis.log",
            maxBytes=5 * 1024 * 1024,
            backupCount=3,
            encoding="utf-8",
        )
        file_handler.setFormatter(formatter)
        root.addHandler(file_handler)

    root.propagate = False
    return root


def get_logger(name: str) -> logging.Logger:
    """Return a child logger under the netaegis namespace."""
    return logging.getLogger(f"netaegis.{name}")
