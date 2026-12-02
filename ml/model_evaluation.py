"""ML and statistical model evaluation helpers for labeled datasets."""

from __future__ import annotations

from typing import Any

from analytics.attack_statistics import AttackStatistics


def evaluate_predictions(
    y_true: list[bool],
    y_pred: list[bool],
    latencies_ms: list[float] | None = None,
) -> dict[str, Any]:
    """Evaluate labeled detection/model predictions using precision, recall, F1, and FPR."""
    return AttackStatistics.evaluate_labeled(y_true, y_pred, latencies_ms=latencies_ms)
