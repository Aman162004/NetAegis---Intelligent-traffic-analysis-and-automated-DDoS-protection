"""Optional ML inference interface with transparent statistical fallback."""

from __future__ import annotations

from typing import Any

from detection.models import TrafficFeatures
from ml.feature_pipeline import FEATURE_NAMES, extract_feature_vector
from ml.model_loader import ModelLoader


class MLInferenceEngine:
    """Runs optional ML classification only when a trained model is loaded."""

    def __init__(self, loader: ModelLoader) -> None:
        self.loader = loader

    def status(self) -> dict[str, Any]:
        return {
            "configured": self.loader.is_ready,
            "enabled": self.loader.enabled,
            "model_version": self.loader.version,
            "status_text": self.loader.status_message,
        }

    def predict(self, features: TrafficFeatures) -> dict[str, Any]:
        if not self.loader.is_ready:
            return {
                "available": False,
                "status_text": self.loader.status_message,
                "prediction": None,
                "confidence": None,
                "model_version": None,
                "explanation": "Statistical detection engine active; no trained ML model loaded.",
            }

        vector = [extract_feature_vector(features)]
        model = self.loader.model
        pred = model.predict(vector)[0]
        confidence = None
        if hasattr(model, "predict_proba"):
            proba = model.predict_proba(vector)[0]
            confidence = round(float(max(proba)), 4)

        top_features: dict[str, float] = {}
        if hasattr(model, "feature_importances_"):
            pairs = sorted(
                zip(FEATURE_NAMES, model.feature_importances_),
                key=lambda x: x[1],
                reverse=True,
            )[:5]
            top_features = {name: round(float(val), 4) for name, val in pairs}

        return {
            "available": True,
            "status_text": self.loader.status_message,
            "prediction": str(pred),
            "confidence": confidence,
            "model_version": self.loader.version,
            "top_feature_importances": top_features,
            "explanation": f"Model v{self.loader.version} predicted '{pred}'",
        }
