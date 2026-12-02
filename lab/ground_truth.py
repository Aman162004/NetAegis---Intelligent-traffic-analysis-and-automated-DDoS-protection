"""Independent recorded labels from externally established UTC epoch intervals."""

import csv
from decimal import Decimal
from pathlib import Path


def recorded_truth(windows, source: Path | None):
    intervals = []
    if source is not None:
        with source.open(newline="") as handle:
            for row in csv.DictReader(handle):
                start, end = Decimal(row["start_epoch"]), Decimal(row["end_epoch"])
                label = row["label"].strip()
                if not (start.is_finite() and end.is_finite() and start < end and label):
                    raise ValueError("Label intervals require finite, increasing timestamps and a nonempty label")
                value = row["attack"].strip().lower()
                if value not in {"true", "false"}:
                    raise ValueError("The attack field must be true or false")
                intervals.append((start, end, label, value == "true"))
        intervals.sort()
        if any(left[1] > right[0] for left, right in zip(intervals, intervals[1:])):
            raise ValueError("Label intervals must be disjoint")

    result, cursor = [], 0
    for index, window in enumerate(windows):
        while cursor < len(intervals) and intervals[cursor][1] <= window.start:
            cursor += 1
        interval = intervals[cursor] if cursor < len(intervals) else None
        full_label = interval and interval[0] <= window.start and window.end <= interval[1]
        result.append({
            "window_start": window.start,
            "label": interval[2] if full_label else "unknown",
            "attack": interval[3] if full_label else None,
            "scored": bool(full_label and 0 < index < len(windows) - 1),
            "onset_epoch": float(interval[0]) if full_label and interval[3] else None,
        })
    return result
