"""Optional ML model loader that never presents an untrained model as operational."""

from __future__ import annotations

from pathlib import Path
from typing import Any


class ModelLoader:
    """Safely loads a trained joblib/pickle model only when enabled and present."""

    STATUS_NOT_CONFIGURED = "ML STATUS: NOT CONFIGURED — STATISTICAL DETECTION ACTIVE"

    def __init__(self, model_path: Path | str, enabled: bool = False) -> None:
        self.model_path = Path(model_path)
        self.enabled = enabled
        self.model: Any = None
        self.version: str | None = None
        self.status_message: str = self.STATUS_NOT_CONFIGURED
        self.load()

    def load(self) -> bool:
        if not self.enabled or not self.model_path.exists():
            self.model = None
            self.version = None
            self.status_message = self.STATUS_NOT_CONFIGURED
            return False

        try:
            import joblib  # type: ignore

            artifact = joblib.load(self.model_path)
            if isinstance(artifact, dict) and "model" in artifact:
                self.model = artifact["model"]
                self.version = str(artifact.get("version", "1.0"))
            else:
                self.model = artifact
                self.version = "1.0"
            self.status_message = f"ML STATUS: ACTIVE (version={self.version})"
            return True
        except Exception as exc:
            self.model = None
            self.version = None
            self.status_message = f"{self.STATUS_NOT_CONFIGURED} (load failed: {exc})"
            return False

    @property
    def is_ready(self) -> bool:
        return self.model is not None
