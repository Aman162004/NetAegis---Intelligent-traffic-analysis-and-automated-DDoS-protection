"""Centralized configuration and YAML policy loading for NetAegis."""

from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml
from dotenv import load_dotenv
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

BASE_DIR = Path(__file__).resolve().parent.parent


def _load_yaml(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    with path.open("r", encoding="utf-8") as handle:
        data = yaml.safe_load(handle) or {}
    if not isinstance(data, dict):
        raise ValueError(f"Expected YAML mapping in {path}")
    return data


def _parse_bool(value: str | bool | None, default: bool = False) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _parse_csv(value: str | None, default: list[str]) -> list[str]:
    if not value:
        return list(default)
    return [item.strip() for item in value.split(",") if item.strip()]


class Settings(BaseModel):
    """Validated runtime settings for NetAegis."""

    model_config = ConfigDict(hide_input_in_errors=True)

    app_host: str = Field(default="127.0.0.1")
    app_port: int = Field(default=8000, ge=1, le=65535)
    app_env: str = Field(default="development")

    database_path: Path = Field(default=BASE_DIR / "storage" / "netaegis.db")
    logs_dir: Path = Field(default=BASE_DIR / "logs")
    pcap_dir: Path = Field(default=BASE_DIR / "pcap_captures")
    reports_dir: Path = Field(default=BASE_DIR / "reports")

    network_interface: str = Field(default="auto")
    packet_capture_enabled: bool = Field(default=False)
    simulation_enabled: bool = Field(default=True)

    detection_window_seconds: int = Field(default=10, ge=1, le=300)
    ewma_alpha: float = Field(default=0.2, gt=0.0, le=1.0)
    ewma_warmup_windows: int = Field(default=10, ge=1, le=500)

    live_firewall_authorized: bool = False
    firewall_mode: str = Field(default="dry_run")
    firewall_backend: str = Field(default="iptables")

    guardian_enabled: bool = Field(default=True)
    guardian_window_seconds: int = Field(default=10, ge=1, le=300)

    dai_watch_threshold: float = Field(default=40.0, ge=0.0, le=100.0)
    dai_guarded_threshold: float = Field(default=70.0, ge=0.0, le=100.0)
    dai_recovery_threshold: float = Field(default=30.0, ge=0.0, le=100.0)

    max_guardian_events: int = Field(default=10000, ge=100, le=1000000)
    max_alert_queue: int = Field(default=1000, ge=10, le=100000)

    pcap_enabled: bool = Field(default=False)
    pcap_retention_files: int = Field(default=25, ge=1, le=10000)
    retention_days: int = Field(default=0, ge=0, le=3650)
    max_pcap_storage_mb: float = Field(default=500.0, ge=1.0, le=100000.0)

    ml_enabled: bool = Field(default=False)
    ml_model_path: Path = Field(default=BASE_DIR / "ml" / "models" / "model.joblib")

    log_level: str = Field(default="INFO")
    cors_origins: list[str] = Field(
        default_factory=lambda: ["http://127.0.0.1:8000", "http://localhost:8000"]
    )
    hmac_secret: str = Field(default="", repr=False)
    api_rate_limit_per_minute: int = Field(default=120, ge=10, le=10000)
    management_ips: list[str] = Field(default_factory=lambda: ["127.0.0.1", "::1"])

    thresholds: dict[str, Any] = Field(default_factory=dict)
    firewall_rules: dict[str, Any] = Field(default_factory=dict)

    @field_validator("firewall_mode")
    @classmethod
    def validate_firewall_mode(cls, value: str) -> str:
        normalized = value.strip().lower()
        if normalized not in {"dry_run", "live"}:
            raise ValueError("FIREWALL_MODE must be 'dry_run' or 'live'")
        return normalized

    @field_validator("firewall_backend")
    @classmethod
    def validate_firewall_backend(cls, value: str) -> str:
        normalized = value.strip().lower()
        if normalized not in {"iptables", "ipset", "nftables"}:
            raise ValueError("FIREWALL_BACKEND must be 'iptables', 'ipset', or 'nftables'")
        return normalized

    @field_validator("log_level")
    @classmethod
    def validate_log_level(cls, value: str) -> str:
        normalized = value.strip().upper()
        if normalized not in {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}:
            raise ValueError(f"Unsupported LOG_LEVEL: {value}")
        return normalized

    @model_validator(mode="after")
    def validate_thresholds(self) -> "Settings":
        if self.app_host not in {"127.0.0.1", "localhost"}:
            raise ValueError("The SOC server requires a loopback APP_HOST")
        if "*" in self.cors_origins:
            raise ValueError("CORS_ORIGINS must list exact trusted origins")
        if self.firewall_mode == "live" and not (
            self.live_firewall_authorized and self.packet_capture_enabled and
            len(self.hmac_secret) >= 32 and self.management_ips
        ):
            raise ValueError("Live firewall mode requires explicit authorization, capture, management IPs, and a signing secret")
        if not (
            self.dai_recovery_threshold
            <= self.dai_watch_threshold
            < self.dai_guarded_threshold
        ):
            raise ValueError(
                "DAI thresholds must satisfy recovery <= watch < guarded"
            )

        dai_weights = (
            self.thresholds.get("guardian", {}).get("dai_weights", {})
        )
        if dai_weights:
            total = sum(float(v) for v in dai_weights.values())
            if abs(total - 1.0) > 1e-6:
                raise ValueError(f"DAI weights must sum to 1.0, got {total}")

        risk_weights = (
            self.thresholds.get("risk_scoring", {}).get("weights", {})
        )
        if risk_weights:
            total = sum(float(v) for v in risk_weights.values())
            if abs(total - 1.0) > 1e-6:
                raise ValueError(f"Risk scoring weights must sum to 1.0, got {total}")

        return self

    def resolve_path(self, raw_path: str | Path) -> Path:
        path = Path(raw_path)
        return path if path.is_absolute() else (BASE_DIR / path).resolve()


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Load, merge, and validate environment and YAML configuration."""
    load_dotenv(BASE_DIR / ".env")

    thresholds = _load_yaml(BASE_DIR / "config" / "thresholds.yaml")
    firewall_rules = _load_yaml(BASE_DIR / "config" / "firewall_rules.yaml")

    raw_db_path = os.getenv("DATABASE_PATH", "storage/netaegis.db")
    raw_ml_path = os.getenv("ML_MODEL_PATH", "ml/models/model.joblib")
    db_path = Path(raw_db_path)
    if not db_path.is_absolute():
        db_path = (BASE_DIR / db_path).resolve()
    ml_path = Path(raw_ml_path)
    if not ml_path.is_absolute():
        ml_path = (BASE_DIR / ml_path).resolve()

    settings = Settings(
        app_host=os.getenv("APP_HOST", "127.0.0.1"),
        app_port=int(os.getenv("APP_PORT", "8000")),
        app_env=os.getenv("APP_ENV", "development"),
        database_path=db_path,
        network_interface=os.getenv("NETWORK_INTERFACE", "auto"),
        packet_capture_enabled=_parse_bool(os.getenv("PACKET_CAPTURE_ENABLED"), False),
        simulation_enabled=_parse_bool(os.getenv("SIMULATION_ENABLED"), True),
        detection_window_seconds=int(os.getenv("DETECTION_WINDOW_SECONDS", "10")),
        ewma_alpha=float(os.getenv("EWMA_ALPHA", "0.2")),
        ewma_warmup_windows=int(os.getenv("EWMA_WARMUP_WINDOWS", "10")),
        live_firewall_authorized=_parse_bool(os.getenv("LIVE_FIREWALL_AUTHORIZED")),
        firewall_mode=os.getenv("FIREWALL_MODE", "dry_run"),
        firewall_backend=os.getenv("FIREWALL_BACKEND", "iptables"),
        guardian_enabled=_parse_bool(os.getenv("GUARDIAN_ENABLED"), True),
        guardian_window_seconds=int(os.getenv("GUARDIAN_WINDOW_SECONDS", "10")),
        dai_watch_threshold=float(os.getenv("DAI_WATCH_THRESHOLD", "40")),
        dai_guarded_threshold=float(os.getenv("DAI_GUARDED_THRESHOLD", "70")),
        dai_recovery_threshold=float(os.getenv("DAI_RECOVERY_THRESHOLD", "30")),
        max_guardian_events=int(os.getenv("MAX_GUARDIAN_EVENTS", "10000")),
        max_alert_queue=int(os.getenv("MAX_ALERT_QUEUE", "1000")),
        pcap_enabled=_parse_bool(os.getenv("PCAP_ENABLED"), False),
        pcap_retention_files=int(os.getenv("PCAP_RETENTION_FILES", "25")),
        retention_days=int(os.getenv("DATABASE_RETENTION_DAYS", "0")),
        max_pcap_storage_mb=float(os.getenv("MAX_PCAP_STORAGE_MB", "500")),
        ml_enabled=_parse_bool(os.getenv("ML_ENABLED"), False),
        ml_model_path=ml_path,
        log_level=os.getenv("LOG_LEVEL", "INFO"),
        cors_origins=_parse_csv(
            os.getenv("CORS_ORIGINS"),
            [f"http://127.0.0.1:{os.getenv('APP_PORT', '8000')}", f"http://localhost:{os.getenv('APP_PORT', '8000')}"],
        ),
        hmac_secret=os.getenv("HMAC_SECRET", ""),
        api_rate_limit_per_minute=int(os.getenv("API_RATE_LIMIT_PER_MINUTE", "120")),
        management_ips=_parse_csv(os.getenv("MANAGEMENT_IPS"), ["127.0.0.1", "::1"]),
        thresholds=thresholds,
        firewall_rules=firewall_rules,
    )

    for directory in (settings.logs_dir, settings.pcap_dir, settings.reports_dir, settings.database_path.parent):
        directory.mkdir(parents=True, exist_ok=True)

    return settings
