"""Generate labeled traffic-feature CSV datasets and optional Vertex AI / local RF training script."""

from __future__ import annotations

import csv
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from detection.feature_extractor import FeatureExtractor
from ml.feature_pipeline import FEATURE_NAMES, extract_feature_vector
from simulation.scenarios import generate_scenario_packets


def export_labeled_dataset(output_csv: Path, windows_per_scenario: int = 15) -> Path:
    """Export labeled feature vectors derived from the exact FeatureExtractor pipeline."""
    output_csv.parent.mkdir(parents=True, exist_ok=True)
    scenarios = [
        ("normal", False),
        ("syn_flood", True),
        ("udp_flood", True),
        ("icmp_flood", True),
        ("distributed", True),
        ("volumetric_spike", True),
    ]
    extractor = FeatureExtractor(window_seconds=10)

    with output_csv.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["session_id", "scenario", *FEATURE_NAMES, "is_attack"])
        for session_idx in range(windows_per_scenario):
            for scenario, is_attack in scenarios:
                packets = generate_scenario_packets(
                    scenario, intensity=(session_idx % 3) + 1
                )
                features = extractor.extract_from_packets(packets, window_seconds=10.0)
                vector = extract_feature_vector(features)
                writer.writerow([f"s{session_idx:03d}", scenario, *vector, int(is_attack)])

    return output_csv


if __name__ == "__main__":
    dest = BASE_DIR / "reports" / "labeled_traffic_dataset.csv"
    print(f"Generated labeled dataset at {export_labeled_dataset(dest)}")
