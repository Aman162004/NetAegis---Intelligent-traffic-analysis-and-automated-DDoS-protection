"""Source diversity, Shannon entropy, and traffic concentration helpers."""

from __future__ import annotations

import math
from collections import Counter
from typing import Iterable


def shannon_entropy(counts: Counter[str] | dict[str, int]) -> float:
    """Compute Shannon entropy H(X) = -sum p(x) log2(p(x)) over a discrete distribution."""
    total = sum(counts.values())
    if total <= 0:
        return 0.0
    entropy = 0.0
    for count in counts.values():
        if count > 0:
            p = count / total
            entropy -= p * math.log2(p)
    return round(entropy, 4)


def compute_distribution(items: Iterable[str], limit: int = 20) -> tuple[dict[str, float], str | None, float]:
    """Return normalized distribution (top N), top key, and top key share."""
    counter = Counter(items)
    total = sum(counter.values())
    if total == 0:
        return {}, None, 0.0
    top_key, top_count = counter.most_common(1)[0]
    distribution = {
        key: round(count / total, 4) for key, count in counter.most_common(limit)
    }
    return distribution, top_key, round(top_count / total, 4)


class SourceDiversityAnalyzer:
    """Evaluates source IP entropy and distributed vs single-source concentration."""

    def analyze(self, src_ips: list[str], dst_ips: list[str]) -> dict[str, object]:
        src_counter = Counter(src_ips)
        dst_counter = Counter(dst_ips)
        src_dist, top_src, top_src_share = compute_distribution(src_ips)
        dst_dist, top_dst, dst_concentration = compute_distribution(dst_ips)
        entropy = shannon_entropy(src_counter)
        unique_sources = len(src_counter)
        max_entropy = math.log2(unique_sources) if unique_sources > 1 else 1.0
        normalized_entropy = min(entropy / max_entropy, 1.0) if unique_sources > 1 else 0.0

        return {
            "unique_src_ips": unique_sources,
            "unique_dst_ips": len(dst_counter),
            "source_ip_distribution": src_dist,
            "top_source_ip": top_src,
            "top_source_share": top_src_share,
            "dst_ip_concentration": dst_concentration,
            "top_dst_ip": top_dst,
            "dst_distribution": dst_dist,
            "source_entropy": entropy,
            "normalized_entropy": round(normalized_entropy, 4),
            "is_distributed_pattern": unique_sources >= 10 and entropy >= 2.5,
        }
