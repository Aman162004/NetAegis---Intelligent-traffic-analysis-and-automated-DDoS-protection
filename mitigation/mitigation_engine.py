"""Policy-driven adaptive mitigation engine integrated with Guardian state and DAI."""

from __future__ import annotations

import time
from collections import defaultdict
from collections.abc import Callable
from datetime import datetime, timezone
from typing import Any

from config.logging_config import get_logger
from detection.models import ThreatEvent
from mitigation.action_validator import ActionValidator
from mitigation.blocklist_manager import BlocklistManager
from mitigation.firewall_manager import FirewallManager
from mitigation.rate_limiter import RateLimiter

logger = get_logger("mitigation.engine")


class MitigationEngine:
    """Translates ThreatEvents and Guardian states into safe, deduplicated mitigation decisions."""

    def __init__(
        self,
        firewall_mode: str = "dry_run",
        firewall_backend: str = "iptables",
        firewall_rules: dict[str, Any] | None = None,
        management_ips: list[str] | None = None,
    ) -> None:
        cfg = (firewall_rules or {}).get("firewall", {})
        allowlist_cfg = cfg.get("allowlist", {})
        thresholds = cfg.get("mitigation_thresholds", {})
        rl_cfg = cfg.get("rate_limit", {})

        self.validator = ActionValidator(
            allowlist_ips=allowlist_cfg.get("ips", ["127.0.0.1", "::1"]),
            allowlist_cidrs=allowlist_cfg.get("cidrs", []),
            management_ips=management_ips or ["127.0.0.1", "::1"],
            protect_private_reserved=True,
            allow_doc_test_nets=(firewall_mode.lower() == "dry_run"),
            max_ttl_seconds=int(cfg.get("max_ttl_seconds", 3600)),
        )
        self.blocklist = BlocklistManager(
            max_active_blocks=int(cfg.get("max_active_blocks", 2048))
        )
        self.firewall = FirewallManager(
            mode=firewall_mode,
            backend=firewall_backend,
            validator=self.validator,
            blocklist=self.blocklist,
            chain_name=str(cfg.get("chain_name", "NETAEGIS_INPUT")),
            ipset_name=str(cfg.get("ipset_name", "netaegis_blocklist")),
            allow_public_interface_rules=bool(cfg.get("allow_public_interface_rules", False)),
        )
        self.rate_limiter = RateLimiter(
            packets_per_second=int(rl_cfg.get("packets_per_second", 50)),
            burst=int(rl_cfg.get("burst", 100)),
        )

        self.default_ttl = int(cfg.get("default_ttl_seconds", 300))
        self.extended_ttl = int(cfg.get("extended_ttl_seconds", 900))
        self.rate_limit_risk_min = float(thresholds.get("rate_limit_risk_min", 50))
        self.block_risk_min = float(thresholds.get("block_risk_min", 75))
        self.min_confidence_for_block = float(thresholds.get("min_confidence_for_block", 0.70))
        self.min_event_persistence = int(thresholds.get("min_event_persistence", 2))

        self._source_persistence: dict[str, list[float]] = defaultdict(list)
        self._dedup_actions: dict[str, float] = {}
        self.history: list[dict[str, Any]] = []

    def _record_persistence(self, source_ip: str, window_seconds: int = 30) -> int:
        now = time.time()
        stamps = [t for t in self._source_persistence[source_ip] if now - t <= window_seconds]
        stamps.append(now)
        self._source_persistence[source_ip] = stamps
        return len(stamps)

    def _is_duplicate_action(self, key: str, cooldown_seconds: int = 10) -> bool:
        now = time.time()
        last = self._dedup_actions.get(key)
        if last is not None and (now - last) < cooldown_seconds:
            return True
        self._dedup_actions[key] = now
        return False

    def prune(self) -> None:
        now = time.time()
        for ip, stamps in tuple(self._source_persistence.items()):
            if not stamps or now - stamps[-1] > 30:
                self._source_persistence.pop(ip)
        for key, stamp in tuple(self._dedup_actions.items()):
            if now - stamp > 10:
                self._dedup_actions.pop(key)

    def evaluate_and_mitigate(
        self,
        threat: ThreatEvent,
        guardian_status: dict[str, Any],
        dry_run_only: bool = False,
        allow_block: Callable[[], bool] | None = None,
    ) -> dict[str, Any]:
        """Decide and optionally apply mitigation using ThreatEvent + Guardian state + budget."""
        dry_run_only = dry_run_only or (threat.simulation_mode and self.firewall.mode == "live")
        g_state = str(guardian_status.get("guardian_state", "NORMAL"))
        dai = float(guardian_status.get("dai_score", guardian_status.get("defense_amplification_index", 0.0)))
        risk = float(threat.risk_score)
        conf = float(threat.confidence)
        source_ip = threat.source_ip

        decisions: list[str] = []
        action_taken = "MONITOR"
        target_ip = source_ip
        result_status = "NO_OP"
        detail = "Traffic monitored; no active enforcement required."
        duration = 0

        if g_state == "WATCH":
            decisions.append("AGGREGATE_ALERTS")
        elif g_state == "GUARDED":
            decisions.extend(["AGGREGATE_ALERTS", "REDUCE_EVIDENCE_SAMPLING"])
        elif g_state == "RECOVERY":
            decisions.append("RECOVER")

        if threat.status == "NORMAL" or risk < 25.0:
            action_taken = "MONITOR"
        elif risk < self.rate_limit_risk_min:
            action_taken = "ALERT"
            detail = f"Moderate risk ({risk:.1f}); alert raised without blocking."
        else:
            # High or Critical threat
            if not source_ip or threat.distributed_attack:
                action_taken = "RATE_LIMIT"
                detail = (
                    f"Distributed/aggregate threat (risk={risk:.1f}, sources={threat.unique_sources}); "
                    "aggregate rate limiting recommended."
                )
                result_status = "POLICY_RECOMMENDATION"
            else:
                valid, val_msg, norm_ip = self.validator.validate_ip(source_ip)
                target_ip = norm_ip or source_ip
                if not valid:
                    action_taken = "ALERT"
                    result_status = "PROTECTED_ALLOWLIST"
                    detail = f"Mitigation skipped due to safety check: {val_msg}"
                else:
                    persistence = (
                        1 + sum(time.time() - stamp <= 30 for stamp in self._source_persistence.get(norm_ip, ()))
                        if dry_run_only else self._record_persistence(norm_ip)
                    )
                    wants_block = (
                        risk >= self.block_risk_min
                        and conf >= self.min_confidence_for_block
                        and persistence >= self.min_event_persistence
                    )
                    if wants_block and (dry_run_only or allow_block is None or allow_block()):
                        dedup_key = f"block:{norm_ip}"
                        if not dry_run_only and self._is_duplicate_action(dedup_key):
                            action_taken = "MONITOR"
                            result_status = "DEDUPLICATED"
                            detail = f"Duplicate block suppressed for {norm_ip}"
                        elif dry_run_only:
                            action_taken = "TEMPORARY_BLOCK"
                            result_status = "DRY_RUN_EVALUATION"
                            duration = self.default_ttl
                            detail = f"Policy preview: would temporarily block {norm_ip} for {duration}s"
                        else:
                            ttl = self.extended_ttl if self.blocklist.is_blocked(norm_ip) else self.default_ttl
                            fw_res = self.firewall.add_temporary_block(
                                norm_ip,
                                ttl_seconds=ttl,
                                reason=threat.explanation,
                                incident_id=threat.event_id,
                            )
                            action_taken = str(fw_res["action"])
                            duration = int(fw_res.get("ttl_seconds", 0))
                            result_status = (
                                "DRY_RUN_APPLIED" if self.firewall.mode == "dry_run" else "SUCCESS"
                            ) if fw_res["success"] else "FAILED"
                            detail = str(fw_res["detail"])
                    else:
                        # Either risk is 50-74 or persistence < min_event_persistence (never block on 1 packet)
                        action_taken = "RATE_LIMIT"
                        duration = 180
                        if not dry_run_only:
                            self.rate_limiter.apply(norm_ip, ttl_seconds=duration)
                            result_status = "DRY_RUN_APPLIED" if self.firewall.mode == "dry_run" else "POLICY_TRACKED"
                        else:
                            result_status = "DRY_RUN_EVALUATION"
                        detail = (
                            f"Rate-limiting {norm_ip} (risk={risk:.1f}, conf={conf:.2f}, persistence={persistence})"
                        )

        decisions.insert(0, action_taken)
        record = {
            "incident_id": threat.event_id,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "action": action_taken,
            "decisions": decisions,
            "target_ip": target_ip,
            "mode": "dry_run" if dry_run_only else self.firewall.mode,
            "result": result_status,
            "duration_seconds": duration,
            "guardian_state": g_state,
            "dai_score": dai,
            "risk_score": risk,
            "detail": detail,
        }
        if not dry_run_only:
            self.history.append(record)
            if len(self.history) > 1000:
                self.history = self.history[-1000:]
        return record
