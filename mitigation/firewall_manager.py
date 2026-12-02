"""Safe Linux firewall manager supporting dry_run (default) and verified live enforcement."""

from __future__ import annotations

import shutil
import subprocess
from typing import Any

from config.logging_config import get_logger
from mitigation.action_validator import ActionValidator
from mitigation.blocklist_manager import BlocklistManager
from mitigation.ipset_manager import IPSetManager

logger = get_logger("mitigation.firewall_manager")


class FirewallManager:
    """Manages iptables/ipset/nftables mitigation with strict dry-run and safety verification."""

    def __init__(
        self,
        mode: str = "dry_run",
        backend: str = "iptables",
        validator: ActionValidator | None = None,
        blocklist: BlocklistManager | None = None,
        chain_name: str = "NETAEGIS_INPUT",
        ipset_name: str = "netaegis_blocklist",
        allow_public_interface_rules: bool = False,
        target_interface: str | None = None,
    ) -> None:
        self.mode = mode.lower()
        if self.mode not in {"dry_run", "live"}:
            raise ValueError("Firewall mode must be 'dry_run' or 'live'")
        self.backend = backend.lower()
        if self.backend not in {"iptables", "ipset", "nftables"}:
            raise ValueError("Firewall backend must be 'iptables', 'ipset', or 'nftables'")

        self.validator = validator or ActionValidator()
        self.blocklist = blocklist or BlocklistManager()
        self.blocklist.auto_expire = self.mode != "live"
        self.chain_name = chain_name
        self.allow_public_interface_rules = allow_public_interface_rules
        self.target_interface = target_interface
        self.ipset_manager = IPSetManager(set_name=ipset_name, dry_run=(self.mode == "dry_run"))
        self._dry_run_rules: list[dict[str, Any]] = []
        self._successful_actions = 0
        self._failed_actions = 0

    def _run_cmd(self, args: list[str]) -> tuple[bool, str]:
        binary = args[0]
        if shutil.which(binary) is None:
            return False, f"Command '{binary}' not found on system"
        try:
            proc = subprocess.run(
                args,
                shell=False,
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            if proc.returncode == 0:
                return True, proc.stdout.strip() or "ok"
            return False, proc.stderr.strip() or f"{binary} failed with exit code {proc.returncode}"
        except Exception as exc:
            return False, str(exc)

    def _verify_live_block(self, ip: str) -> bool:
        if self.backend == "iptables":
            rule, _ = self._run_cmd(["iptables", "-C", self.chain_name, "-s", ip, "-j", "DROP"])
            attached, _ = self._run_cmd(["iptables", "-C", "INPUT", "-j", self.chain_name])
            return rule and attached
        if self.backend == "ipset":
            ok, _ = self._run_cmd(["ipset", "test", self.ipset_manager.set_name, ip])
            return ok
        ok, _ = self._run_cmd(["nft", "get", "element", "inet", "netaegis", "blocklist", "{", ip, "}"])
        return ok

    def add_temporary_block(
        self,
        ip: str,
        ttl_seconds: int = 300,
        reason: str = "DDoS mitigation",
        incident_id: str | None = None,
    ) -> dict[str, Any]:
        valid, msg, normalized_ip = self.validator.validate_ip(ip)
        if not valid or normalized_ip is None:
            self._failed_actions += 1
            return {
                "success": False,
                "action": "REJECTED",
                "ip": ip,
                "mode": self.mode,
                "detail": msg,
            }

        self.cleanup_expired_blocks()
        ttl = self.validator.validate_ttl(ttl_seconds)
        already_blocked = self.blocklist.is_blocked(normalized_ip)

        if self.mode == "dry_run":
            action_kind, entry = self.blocklist.add_or_extend(
                normalized_ip, ttl, reason, incident_id=incident_id, mode="dry_run"
            )
            if action_kind == "CAPACITY_REACHED":
                self._failed_actions += 1
                return {
                    "success": False,
                    "action": "CAPACITY_REACHED",
                    "ip": normalized_ip,
                    "mode": "dry_run",
                    "detail": "Maximum active blocks reached",
                }
            if not already_blocked:
                self._dry_run_rules.append({
                    "ip": normalized_ip,
                    "backend": self.backend,
                    "ttl_seconds": ttl,
                    "reason": reason,
                })
            self._successful_actions += 1
            return {
                "success": True,
                "action": action_kind,
                "ip": normalized_ip,
                "mode": "dry_run",
                "ttl_seconds": ttl,
                "entry": entry,
                "detail": f"Dry-run {action_kind.lower()} recorded for {normalized_ip} ({ttl}s)",
            }

        # Live enforcement requires safe interface policy when restricting public interfaces
        if self.target_interface and not self.allow_public_interface_rules:
            self._failed_actions += 1
            return {
                "success": False,
                "action": "REJECTED",
                "ip": normalized_ip,
                "mode": "live",
                "detail": "Public interface rules require explicit configuration",
            }

        if already_blocked and not self._verify_live_block(normalized_ip):
            self._failed_actions += 1
            return {"success": False, "action": "FAILED", "ip": normalized_ip, "mode": "live",
                    "detail": "Existing rule could not be verified"}
        if already_blocked:
            action_kind, entry = self.blocklist.add_or_extend(
                normalized_ip, ttl, reason, incident_id=incident_id, mode="live"
            )
            if self.backend == "ipset":
                ok, detail = self.ipset_manager.add_ip(normalized_ip, ttl)
                if not ok:
                    self._failed_actions += 1
                    return {"success": False, "action": "FAILED", "ip": normalized_ip, "mode": "live", "detail": detail}
            self._successful_actions += 1
            return {
                "success": True,
                "action": action_kind,
                "ip": normalized_ip,
                "mode": "live",
                "ttl_seconds": ttl,
                "entry": entry,
                "detail": f"Extended live block for {normalized_ip}",
            }

        if len(self.blocklist.list_active()) >= self.blocklist.max_active_blocks:
            self._failed_actions += 1
            return {"success": False, "action": "CAPACITY_REACHED", "ip": normalized_ip, "mode": "live",
                    "detail": "Maximum active blocks reached"}

        ok = False
        detail = ""
        if self.backend == "ipset":
            ok, detail = self.ipset_manager.add_ip(normalized_ip, ttl)
        elif self.backend == "iptables":
            attached, detail = self._run_cmd(["iptables", "-C", "INPUT", "-j", self.chain_name])
            if not attached:
                self._failed_actions += 1
                return {"success": False, "action": "FAILED", "ip": normalized_ip, "mode": "live",
                        "detail": "The configured iptables chain must already be attached to INPUT"}
            check_ok, _ = self._run_cmd(["iptables", "-C", self.chain_name, "-s", normalized_ip, "-j", "DROP"])
            if check_ok:
                return {"success": False, "action": "PREEXISTING_RULE", "ip": normalized_ip, "mode": "live",
                        "detail": "A matching rule is already present outside the current session"}
            else:
                ok, detail = self._run_cmd(["iptables", "-A", self.chain_name, "-s", normalized_ip, "-j", "DROP"])
        elif self.backend == "nftables":
            ok, detail = self._run_cmd(["nft", "add", "element", "inet", "netaegis", "blocklist", "{", normalized_ip, "}"])

        if not ok or not self._verify_live_block(normalized_ip):
            self._failed_actions += 1
            logger.error("Live firewall block failed verification for %s: %s", normalized_ip, detail)
            return {
                "success": False,
                "action": "FAILED",
                "ip": normalized_ip,
                "mode": "live",
                "detail": detail or "Verification of live rule failed",
            }

        action_kind, entry = self.blocklist.add_or_extend(
            normalized_ip, ttl, reason, incident_id=incident_id, mode="live"
        )
        self._successful_actions += 1
        return {
            "success": True,
            "action": action_kind,
            "ip": normalized_ip,
            "mode": "live",
            "ttl_seconds": ttl,
            "entry": entry,
            "detail": f"Live rule verified for {normalized_ip}",
        }

    def remove_temporary_block(self, ip: str) -> dict[str, Any]:
        try:
            normalized_ip = str(self.validator.validate_ip(ip)[2] or ip)
        except Exception:
            normalized_ip = ip

        if self.mode == "dry_run":
            removed = self.blocklist.remove(normalized_ip)
            self._dry_run_rules = [r for r in self._dry_run_rules if r["ip"] != normalized_ip]
            if removed:
                self._successful_actions += 1
            return {
                "success": True,
                "action": "UNBLOCK",
                "ip": normalized_ip,
                "mode": "dry_run",
                "removed": removed,
                "detail": f"Dry-run unblock processed for {normalized_ip}",
            }

        ok = True
        detail = "ok"
        if self.backend == "ipset":
            ok, detail = self.ipset_manager.remove_ip(normalized_ip)
        elif self.backend == "iptables":
            ok, detail = self._run_cmd(["iptables", "-D", self.chain_name, "-s", normalized_ip, "-j", "DROP"])
        elif self.backend == "nftables":
            ok, detail = self._run_cmd(["nft", "delete", "element", "inet", "netaegis", "blocklist", "{", normalized_ip, "}"])

        if not ok:
            self._failed_actions += 1
            return {"success": False, "action": "UNBLOCK_FAILED", "ip": normalized_ip, "mode": "live", "detail": detail}
        self.blocklist.remove(normalized_ip)
        self._successful_actions += 1
        return {"success": True, "action": "UNBLOCK", "ip": normalized_ip, "mode": "live", "detail": detail}

    def cleanup_expired_blocks(self) -> list[str]:
        if self.mode == "dry_run":
            # Topology and policy readers may already have purged expired entries.
            expired = self.blocklist.cleanup_expired()
            active = {item["ip"] for item in self.blocklist.list_active()}
            self._dry_run_rules = [item for item in self._dry_run_rules if item["ip"] in active]
            return expired
        return [ip for ip in self.blocklist.expired_targets() if self.remove_temporary_block(ip)["success"]]

    def rollback_all(self) -> dict[str, Any]:
        """Emergency rollback removing all NetAegis-managed blocks."""
        ips = self.blocklist.clear()
        if self.mode == "dry_run":
            self._dry_run_rules.clear()
            return {"success": True, "mode": "dry_run", "cleared_ips": ips}

        if self.backend == "ipset":
            ok, detail = self.ipset_manager.flush()
            return {"success": ok, "mode": "live", "cleared_ips": ips, "detail": detail}
        if self.backend == "iptables":
            ok, detail = self._run_cmd(["iptables", "-F", self.chain_name])
            return {"success": ok, "mode": "live", "cleared_ips": ips, "detail": detail}
        return {"success": False, "mode": "live", "cleared_ips": ips, "detail": "Manual nftables flush required"}

    def query_rules(self) -> dict[str, Any]:
        self.cleanup_expired_blocks()
        if self.mode == "dry_run":
            return {
                "mode": "dry_run",
                "backend": self.backend,
                "active_blocks": self.blocklist.list_active(),
                "rules": list(self._dry_run_rules),
                "successful_actions": self._successful_actions,
                "failed_actions": self._failed_actions,
            }
        if self.backend == "ipset":
            raw = self.ipset_manager.list_entries()
        elif self.backend == "iptables":
            ok, out = self._run_cmd(["iptables", "-S", self.chain_name])
            raw = {"ok": ok, "output": out}
        else:
            ok, out = self._run_cmd(["nft", "list", "ruleset"])
            raw = {"ok": ok, "output": out}
        return {
            "mode": "live",
            "backend": self.backend,
            "active_blocks": self.blocklist.list_active(),
            "backend_state": raw,
            "successful_actions": self._successful_actions,
            "failed_actions": self._failed_actions,
        }
