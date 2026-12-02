"""Bounded offline capture reader. Input timestamps define the window boundaries."""

from decimal import Decimal, ROUND_FLOOR
from pathlib import Path

from scapy.all import PcapReader, conf  # Registers Ethernet, cooked capture, and raw-IP layers.

from detection.packet_sniffer import PacketSniffer
from lab.traffic_orchestrator import Window


def read_capture(path: Path, width: int, max_packets: int, max_windows: int):
    """Read PCAP, gzip PCAP or PCAPNG without transmitting or re-timestamping."""
    if not path.is_file():
        raise ValueError(f"Capture is not a regular file: {path}")
    decoder = PacketSniffer(simulation_fallback=False)
    windows = {}
    packets_read = unsupported = out_of_order = 0
    first_time = earliest = latest = prev_time = None
    truncated = False
    with PcapReader(str(path)) as reader:
        for packet in reader:
            if packets_read == max_packets:
                truncated = True
                break
            packets_read += 1
            timestamp = Decimal(str(packet.time))
            if not timestamp.is_finite():
                unsupported += 1
                continue
            start = int((timestamp / width).to_integral_value(rounding=ROUND_FLOOR)) * width
            if first_time is None:
                first_time = start
            if start < first_time - (max_windows - 1) * width or start >= first_time + max_windows * width:
                truncated = True
                break
            earliest = start if earliest is None else min(earliest, start)
            latest = start if latest is None else max(latest, start)
            if (latest - earliest) // width >= max_windows:
                raise ValueError("Capture arrived out of order beyond the permitted window span")
            if prev_time is not None and timestamp < prev_time:
                out_of_order += 1
            prev_time = timestamp
            metadata = decoder.extract_metadata(packet)
            if metadata is None:
                unsupported += 1
                continue
            windows.setdefault(start, []).append((timestamp, metadata))
    if not windows:
        raise ValueError(f"No supported IPv4 observations in {path} ({packets_read} records inspected)")

    result = []
    for start in range(earliest, latest + width, width):
        batch = sorted(windows.get(start, ()), key=lambda record: record[0])
        result.append(Window(start, start + width, [item[1] for item in batch], [str(item[0]) for item in batch]))
    return result, {
        "reader": conf.version, "records_read": packets_read, "accepted_ipv4": sum(len(w.packets) for w in result),
        "unsupported_or_invalid": unsupported, "window_limit_excluded_record": packets_read - unsupported - sum(len(w.packets) for w in result),
        "out_of_order_records": out_of_order, "bounded_prefix": truncated,
    }
