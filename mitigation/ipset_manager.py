"""Safe subprocess wrapper for Linux ipset management with dry-run support."""

from __future__ import annotations

import shutil
import subprocess
from typing import Any


class IPSetManager:
    """Executes ipset operations using safe argument lists (no shell interpolation)."""

    def __init__(self, set_name: str = "netaegis_blocklist", dry_run: bool = True) -> None:
        self.set_name = set_name
        self.dry_run = dry_run
        self._dry_run_entries: set[str] = set()

    def _run(self, args: list[str]) -> tuple[bool, str]:
        if shutil.which("ipset") is None:
            return False, "ipset binary not found on system"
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
            return False, proc.stderr.strip() or f"ipset exited with code {proc.returncode}"
        except Exception as exc:
            return False, str(exc)

    def ensure_set(self) -> tuple[bool, str]:
        if self.dry_run:
            return True, f"dry_run: ensured ipset {self.set_name}"
        return self._run(
            ["ipset", "create", self.set_name, "hash:ip", "timeout", "3600", "-exist"]
        )

    def add_ip(self, ip: str, ttl_seconds: int) -> tuple[bool, str]:
        if self.dry_run:
            self._dry_run_entries.add(ip)
            return True, f"dry_run: ipset add {self.set_name} {ip} timeout {ttl_seconds}"
        ok, msg = self.ensure_set()
        if not ok:
            return False, msg
        return self._run(
            ["ipset", "add", self.set_name, ip, "timeout", str(int(ttl_seconds)), "-exist"]
        )

    def remove_ip(self, ip: str) -> tuple[bool, str]:
        if self.dry_run:
            self._dry_run_entries.discard(ip)
            return True, f"dry_run: ipset del {self.set_name} {ip}"
        return self._run(["ipset", "del", self.set_name, ip, "-exist"])

    def list_entries(self) -> dict[str, Any]:
        if self.dry_run:
            return {"mode": "dry_run", "set_name": self.set_name, "entries": sorted(self._dry_run_entries)}
        ok, output = self._run(["ipset", "list", self.set_name])
        return {"mode": "live", "set_name": self.set_name, "ok": ok, "output": output}

    def flush(self) -> tuple[bool, str]:
        if self.dry_run:
            self._dry_run_entries.clear()
            return True, f"dry_run: flushed {self.set_name}"
        return self._run(["ipset", "flush", self.set_name])
