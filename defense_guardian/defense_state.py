"""Guardian operating state machine (NORMAL, WATCH, GUARDED, RECOVERY) with hysteresis."""

from __future__ import annotations

from collections import deque
from datetime import datetime, timezone
from typing import Any

from defense_guardian.recovery_controller import RecoveryController


VALID_GUARDIAN_STATES = ("NORMAL", "WATCH", "GUARDED", "RECOVERY")


class DefenseStateMachine:
    """Manages Guardian state transitions with hysteresis and transition history."""

    def __init__(
        self,
        watch_threshold: float = 40.0,
        guarded_threshold: float = 70.0,
        recovery_threshold: float = 30.0,
        stable_windows_required: int = 3,
        recovery_step_rate: float = 0.25,
    ) -> None:
        if not (recovery_threshold <= watch_threshold < guarded_threshold):
            raise ValueError("Thresholds must satisfy recovery <= watch < guarded")
        self.watch_threshold = watch_threshold
        self.guarded_threshold = guarded_threshold
        self.recovery_threshold = recovery_threshold

        self.state = "NORMAL"
        self.reason = "System operating within configured defensive budgets."
        self.recovery = RecoveryController(
            stable_windows_required=stable_windows_required, step_rate=recovery_step_rate
        )
        self.transitions: deque[dict[str, Any]] = deque(maxlen=200)
        self.state_entered_at = datetime.now(timezone.utc).isoformat()

    def update(self, dai_score: float, dominant_component: str | None = None) -> dict[str, Any]:
        previous = self.state
        comp_hint = f" (primary driver: {dominant_component})" if dominant_component else ""

        if self.state == "NORMAL":
            if dai_score >= self.guarded_threshold:
                self.state = "GUARDED"
                self.reason = f"DAI ({dai_score:.2f}) >= guarded threshold ({self.guarded_threshold:.1f}){comp_hint}."
            elif dai_score >= self.watch_threshold:
                self.state = "WATCH"
                self.reason = f"DAI ({dai_score:.2f}) >= watch threshold ({self.watch_threshold:.1f}){comp_hint}."
            else:
                self.reason = f"DAI ({dai_score:.2f}) within normal operating budget."

        elif self.state == "WATCH":
            if dai_score >= self.guarded_threshold:
                self.state = "GUARDED"
                self.reason = f"DAI ({dai_score:.2f}) escalated past guarded threshold ({self.guarded_threshold:.1f}){comp_hint}."
            elif dai_score <= self.recovery_threshold:
                self.state = "RECOVERY"
                self.recovery.reset()
                completed, factor = self.recovery.step(dai_score, self.recovery_threshold)
                if completed:
                    self.state = "NORMAL"
                    self.reason = "Recovery stability achieved; restored NORMAL operations."
                else:
                    self.reason = (
                        f"DAI ({dai_score:.2f}) fell below recovery threshold ({self.recovery_threshold:.1f}); "
                        f"gradual recovery ({factor:.0%} rate)."
                    )
            else:
                # Hysteresis band between recovery_threshold and watch_threshold keeps WATCH stable
                self.reason = f"Holding WATCH state (DAI={dai_score:.2f}, hysteresis recovery <= {self.recovery_threshold:.1f})."

        elif self.state == "GUARDED":
            if dai_score < self.watch_threshold:
                self.state = "RECOVERY"
                self.recovery.reset()
                completed, factor = self.recovery.step(dai_score, self.recovery_threshold)
                if completed:
                    self.state = "NORMAL"
                    self.reason = "Recovery stability achieved; restored NORMAL operations."
                else:
                    self.reason = (
                        f"Workload eased from GUARDED (DAI={dai_score:.2f}); entering RECOVERY "
                        f"({factor:.0%} restoration)."
                    )
            else:
                self.reason = f"Maintaining GUARDED protections (DAI={dai_score:.2f}){comp_hint}."

        elif self.state == "RECOVERY":
            if dai_score >= self.guarded_threshold:
                self.state = "GUARDED"
                self.recovery.reset()
                self.reason = f"DAI ({dai_score:.2f}) spiked during recovery; returning to GUARDED{comp_hint}."
            elif dai_score >= self.watch_threshold:
                self.state = "WATCH"
                self.recovery.reset()
                self.reason = f"DAI ({dai_score:.2f}) rose during recovery; shifting to WATCH{comp_hint}."
            else:
                completed, factor = self.recovery.step(dai_score, self.recovery_threshold)
                if completed:
                    self.state = "NORMAL"
                    self.reason = "Stable recovery interval satisfied; restored NORMAL mode."
                else:
                    self.reason = (
                        f"Recovering gradually ({self.recovery.stable_windows}/"
                        f"{self.recovery.stable_windows_required} stable windows, rate={factor:.0%})."
                    )

        if self.state != previous:
            ts = datetime.now(timezone.utc).isoformat()
            self.state_entered_at = ts
            self.transitions.append({
                "timestamp": ts,
                "from_state": previous,
                "to_state": self.state,
                "dai_score": round(dai_score, 2),
                "reason": self.reason,
            })

        return {
            "state": self.state,
            "previous_state": previous,
            "transitioned": self.state != previous,
            "reason": self.reason,
            "recovery": self.recovery.status(),
            "recent_transitions": list(self.transitions)[-20:],
        }

    def policy_for_state(self) -> dict[str, Any]:
        """Operational policy directives enforcing priority preservation."""
        if self.state == "NORMAL":
            return {
                "critical_detection": True,
                "essential_mitigation": True,
                "alert_deduplication": False,
                "alert_batching": False,
                "evidence_sampling_rate": 1.0,
                "websocket_hz": 2.0,
                "allow_pcap_capture": True,
                "allow_deep_inspection": True,
            }
        if self.state == "WATCH":
            return {
                "critical_detection": True,
                "essential_mitigation": True,
                "alert_deduplication": True,
                "alert_batching": False,
                "evidence_sampling_rate": 0.75,
                "websocket_hz": 1.0,
                "allow_pcap_capture": True,
                "allow_deep_inspection": True,
            }
        if self.state == "GUARDED":
            return {
                "critical_detection": True,
                "essential_mitigation": True,
                "alert_deduplication": True,
                "alert_batching": True,
                "evidence_sampling_rate": 0.25,
                "websocket_hz": 0.5,
                "allow_pcap_capture": False,
                "allow_deep_inspection": False,
            }
        # RECOVERY
        factor = self.recovery.restoration_factor
        return {
            "critical_detection": True,
            "essential_mitigation": True,
            "alert_deduplication": True,
            "alert_batching": factor < 0.75,
            "evidence_sampling_rate": round(0.25 + 0.75 * factor, 2),
            "websocket_hz": round(0.5 + 1.5 * factor, 2),
            "allow_pcap_capture": factor >= 0.75,
            "allow_deep_inspection": factor >= 0.75,
        }
