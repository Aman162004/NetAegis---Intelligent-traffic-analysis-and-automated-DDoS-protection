"""Gradual recovery controller preventing immediate oscillation back to NORMAL."""

from __future__ import annotations


class RecoveryController:
    """Requires stable low DAI windows before transitioning RECOVERY -> NORMAL."""

    def __init__(self, stable_windows_required: int = 3, step_rate: float = 0.25) -> None:
        if stable_windows_required <= 0:
            raise ValueError("stable_windows_required must be positive")
        if not 0.0 < step_rate <= 1.0:
            raise ValueError("step_rate must be in (0, 1]")
        self.stable_windows_required = stable_windows_required
        self.step_rate = step_rate
        self.stable_windows = 0
        self.restoration_factor = 0.5  # Starts at 50% capacity on recovery entry

    def reset(self) -> None:
        self.stable_windows = 0
        self.restoration_factor = 0.5

    def step(self, dai_score: float, recovery_threshold: float) -> tuple[bool, float]:
        """Advance recovery if DAI stays below recovery_threshold; return (completed, restoration_factor)."""
        if dai_score <= recovery_threshold:
            self.stable_windows += 1
            self.restoration_factor = min(
                1.0,
                round(0.5 + (self.stable_windows / self.stable_windows_required) * 0.5, 3),
            )
            if self.stable_windows >= self.stable_windows_required:
                return True, 1.0
            return False, self.restoration_factor

        # Pressure bounced slightly above recovery threshold: hold progress without instant NORMAL jump
        self.stable_windows = max(0, self.stable_windows - 1)
        self.restoration_factor = max(0.5, round(self.restoration_factor - self.step_rate * 0.5, 3))
        return False, self.restoration_factor

    def status(self) -> dict[str, float | int]:
        return {
            "stable_windows": self.stable_windows,
            "stable_windows_required": self.stable_windows_required,
            "restoration_factor": self.restoration_factor,
        }
