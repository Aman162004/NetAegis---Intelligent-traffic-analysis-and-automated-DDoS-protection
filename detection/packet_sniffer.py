"""Passive IPv4 packet capture engine using Scapy with bounded queue and simulation fallback."""

from __future__ import annotations

import ipaddress
import math
import queue
import socket
import struct
import threading
import time
from typing import Any

from config.logging_config import get_logger
from detection.models import PacketMetadata

logger = get_logger("detection.packet_sniffer")


class PacketSniffer:
    """Observes network packets passively and feeds a bounded metadata queue."""

    def __init__(
        self,
        interface: str = "auto",
        bpf_filter: str = "ip",
        max_queue_size: int = 5000,
        simulation_fallback: bool = True,
    ) -> None:
        self.interface = interface
        self.bpf_filter = bpf_filter
        self.packet_queue: queue.Queue[PacketMetadata] = queue.Queue(maxsize=max_queue_size)
        self.simulation_fallback = simulation_fallback

        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._running = False
        self._mode = "idle"  # live, simulation_fallback, stopped, idle
        self._last_error: str | None = None
        self._capture_interface: str | None = None
        self._dropped_packets = 0
        self._captured_packets = 0
        self._kernel_dropped_packets: int | None = None
        self._lock = threading.Lock()

    @property
    def is_running(self) -> bool:
        return self._running

    @property
    def mode(self) -> str:
        return self._mode

    def get_stats(self) -> dict[str, Any]:
        return {
            "running": self._running,
            "mode": self._mode,
            "interface": self._capture_interface or self.interface,
            "configured_interface": self.interface,
            "bpf_filter": self.bpf_filter,
            "queue_size": self.packet_queue.qsize(),
            "max_queue_size": self.packet_queue.maxsize,
            "captured_packets": self._captured_packets,
            "dropped_packets": self._dropped_packets,
            "kernel_dropped_packets": self._kernel_dropped_packets,
            "last_error": self._last_error,
        }

    def enqueue_packet(self, metadata: PacketMetadata) -> bool:
        """Push packet metadata into bounded queue without blocking."""
        try:
            self.packet_queue.put_nowait(metadata)
            with self._lock:
                self._captured_packets += 1
            return True
        except queue.Full:
            with self._lock:
                self._dropped_packets += 1
            return False

    def extract_metadata(self, packet: Any, simulation_mode: bool = False) -> PacketMetadata | None:
        """Extract normalized IPv4 metadata from a Scapy packet or packet-like object."""
        try:
            from scapy.layers.inet import ICMP, IP, TCP, UDP  # type: ignore
        except Exception:
            IP = TCP = UDP = ICMP = None  # type: ignore

        if IP is not None and hasattr(packet, "haslayer") and packet.haslayer(IP):
            ip_layer = packet[IP]
            try:
                src_ip = str(ipaddress.ip_address(ip_layer.src))
                dst_ip = str(ipaddress.ip_address(ip_layer.dst))
                packet_size = len(packet)
                ts = float(getattr(packet, "time", time.time()))
            except (ValueError, TypeError, OverflowError):
                return None
            if not math.isfinite(ts):
                return None

            if isinstance(ip_layer.payload, TCP):
                tcp_layer = ip_layer.payload
                flags = str(tcp_layer.flags)
                is_syn = "S" in flags
                is_ack = "A" in flags
                return PacketMetadata(
                    timestamp=ts,
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    src_port=int(tcp_layer.sport),
                    dst_port=int(tcp_layer.dport),
                    protocol="TCP",
                    packet_size=packet_size,
                    tcp_flags=flags,
                    is_syn=is_syn,
                    is_ack=is_ack,
                    is_syn_only=is_syn and not is_ack,
                    simulation_mode=simulation_mode,
                )
            if isinstance(ip_layer.payload, UDP):
                udp_layer = ip_layer.payload
                return PacketMetadata(
                    timestamp=ts,
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    src_port=int(udp_layer.sport),
                    dst_port=int(udp_layer.dport),
                    protocol="UDP",
                    packet_size=packet_size,
                    is_udp=True,
                    simulation_mode=simulation_mode,
                )
            if isinstance(ip_layer.payload, ICMP):
                return PacketMetadata(
                    timestamp=ts,
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    protocol="ICMP",
                    packet_size=packet_size,
                    is_icmp=True,
                    simulation_mode=simulation_mode,
                )
            return PacketMetadata(
                timestamp=ts,
                src_ip=src_ip,
                dst_ip=dst_ip,
                protocol="OTHER",
                packet_size=packet_size,
                simulation_mode=simulation_mode,
            )
        return None

    def _handle_scapy_packet(self, packet: Any) -> None:
        meta = self.extract_metadata(packet, simulation_mode=False)
        if meta is not None:
            self.enqueue_packet(meta)

    def _capture_loop(self) -> None:
        try:
            from scapy.all import conf, sniff  # type: ignore

            iface = None if self.interface in ("", "auto", None) else self.interface
            if iface is not None and iface not in conf.ifaces:
                raise OSError(f"Network interface '{iface}' is unavailable")

            def mark_capture_ready() -> None:
                selected = iface or conf.iface
                self._capture_interface = str(selected)
                self._mode = "live"

            logger.info("Starting passive Scapy capture on interface=%s", iface or "default")
            with conf.L2listen(iface=iface, filter=self.bpf_filter) as capture:
                try:
                    while not self._stop_event.is_set():
                        sniff(
                            opened_socket=capture,
                            prn=self._handle_scapy_packet,
                            store=False,
                            timeout=1,
                            started_callback=mark_capture_ready,
                            stop_filter=lambda _: self._stop_event.is_set(),
                        )
                finally:
                    # Linux AF_PACKET exposes received and dropped counters on the socket.
                    if getattr(getattr(capture, "ins", None), "family", None) == getattr(socket, "AF_PACKET", -1):
                        try:
                            counters = capture.ins.getsockopt(getattr(socket, "SOL_PACKET", 263), 6, 8)
                            self._kernel_dropped_packets = struct.unpack("=II", counters)[1]
                        except OSError:
                            pass
        except Exception as exc:
            self._last_error = str(exc)
            logger.warning("Live packet capture unavailable (%s)", exc)
            if self.simulation_fallback:
                self._mode = "simulation_fallback"
            else:
                self._mode = "stopped"
        finally:
            self._running = False

    def start(self, enable_live: bool = False) -> str:
        """Start capture thread if live capture is enabled; otherwise remain in simulation fallback."""
        if self._running:
            return self._mode

        self._stop_event.clear()
        self._last_error = None
        self._capture_interface = None
        self._kernel_dropped_packets = None
        if not enable_live:
            self._mode = "simulation_fallback" if self.simulation_fallback else "stopped"
            self._running = False
            return self._mode

        self._mode = "starting"
        self._running = True
        self._thread = threading.Thread(
            target=self._capture_loop, name="netaegis-packet-sniffer", daemon=True
        )
        self._thread.start()
        return self._mode

    def stop(self) -> None:
        """Gracefully signal capture thread to stop and wait briefly."""
        self._stop_event.set()
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=2.0)
        self._running = False
        self._mode = "stopped"

    def drain_packets(self, max_items: int = 1000) -> list[PacketMetadata]:
        """Drain up to max_items metadata records from the bounded queue."""
        batch: list[PacketMetadata] = []
        for _ in range(max_items):
            try:
                batch.append(self.packet_queue.get_nowait())
            except queue.Empty:
                break
        return batch
