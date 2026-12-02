"""Safety validator for IP targets, allowlists, management addresses, and mitigation parameters."""

from __future__ import annotations

import ipaddress
import socket
from typing import Iterable


_DOC_TEST_NETS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("2001:db8::/32"),
)


class ActionValidator:
    """Validates IPv4/IPv6 targets and blocks unsafe mitigation against protected addresses."""

    def __init__(
        self,
        allowlist_ips: Iterable[str] = (),
        allowlist_cidrs: Iterable[str] = (),
        management_ips: Iterable[str] = ("127.0.0.1", "::1"),
        protect_private_reserved: bool = True,
        allow_doc_test_nets: bool = False,
        max_ttl_seconds: int = 3600,
    ) -> None:
        self.protect_private_reserved = protect_private_reserved
        self.allow_doc_test_nets = allow_doc_test_nets
        self.max_ttl_seconds = max_ttl_seconds

        self.allowlist_ips: set[str] = set()
        for ip_str in allowlist_ips:
            self.allowlist_ips.add(str(ipaddress.ip_address(ip_str)))

        for mgmt in management_ips:
            self.allowlist_ips.add(str(ipaddress.ip_address(mgmt)))

        # Protect local host primary addresses automatically
        for local_ip in self._discover_local_ips():
            self.allowlist_ips.add(local_ip)

        self.allowlist_networks = [
            ipaddress.ip_network(cidr, strict=False) for cidr in allowlist_cidrs
        ]

    @staticmethod
    def _discover_local_ips() -> set[str]:
        discovered: set[str] = {"127.0.0.1", "::1"}
        try:
            hostname = socket.gethostname()
            for info in socket.getaddrinfo(hostname, None):
                addr = info[4][0].split("%")[0]
                try:
                    discovered.add(str(ipaddress.ip_address(addr)))
                except ValueError:
                    continue
        except Exception:
            pass
        return discovered

    def validate_ip(self, raw_ip: str | None) -> tuple[bool, str, str | None]:
        """Validate IP syntax and verify it is safe to target with mitigation."""
        if not raw_ip or not isinstance(raw_ip, str):
            return False, "Missing IP address", None
        try:
            ip_obj = ipaddress.ip_address(raw_ip.strip())
        except ValueError:
            return False, f"Invalid IP address: {raw_ip}", None

        normalized = str(ip_obj)
        if ip_obj.is_loopback:
            return False, f"Protected loopback address: {normalized}", normalized
        if ip_obj.is_unspecified or ip_obj.is_multicast:
            return False, f"Protected special-use address: {normalized}", normalized
        if ip_obj.is_link_local:
            return False, f"Protected link-local address: {normalized}", normalized
        if normalized in self.allowlist_ips:
            return False, f"Address is in protected allowlist/management IPs: {normalized}", normalized
        is_doc_test_net = any(
            ip_obj.version == net.version and ip_obj in net for net in _DOC_TEST_NETS
        )
        if self.protect_private_reserved and (ip_obj.is_private or ip_obj.is_reserved):
            if not (self.allow_doc_test_nets and is_doc_test_net):
                return False, f"Protected private/reserved address: {normalized}", normalized
        for net in self.allowlist_networks:
            if ip_obj.version == net.version and ip_obj in net:
                return False, f"Address matches allowlist network {net}: {normalized}", normalized
        return True, "Valid target IP", normalized

    def validate_ttl(self, ttl_seconds: int) -> int:
        if ttl_seconds <= 0:
            raise ValueError("TTL must be positive")
        return min(int(ttl_seconds), self.max_ttl_seconds)
