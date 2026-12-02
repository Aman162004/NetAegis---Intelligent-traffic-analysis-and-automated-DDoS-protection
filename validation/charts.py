"""Render publication-style PNGs from CSV evidence using Matplotlib."""
from __future__ import annotations

import csv
from pathlib import Path
import sys

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt


def read(path):
    with path.open(newline="") as file:
        return list(csv.DictReader(file))


def run(base: Path):
    maths = read(base / "validation" / "FORMULA_VALIDATION.csv")
    experiments = base / "experiments"
    detection = read(experiments / "detection_metrics.csv")
    aggregate = read(experiments / "aggregate_results.csv")
    raw = read(experiments / "raw_results.csv")
    states = read(experiments / "guardian_transitions.csv")
    output = base / "charts"
    output.mkdir(parents=True, exist_ok=True)
    plt.rcParams.update({"axes.spines.top": False, "axes.spines.right": False, "font.size": 10})
    palette = ("#566b8b", "#008d9c", "#ca622a")
    modes = ("A_static", "B_statistical", "C_guardian")
    mode_labels = ("Static", "Statistical", "Guardian")

    def save(fig, name, source):
        fig.text(.02, .01, source, fontsize=7, color="#4a6277")
        fig.tight_layout(rect=(0, .035, 1, 1))
        fig.savefig(output / f"{name}.png", dpi=165, facecolor="white")
        plt.close(fig)

    subsets = [
        ("EWMA", "mean_pps", lambda row: row["case"].startswith("canonical:"), "ewma_validation", "EWMA mean on the canonical trace", "Packets/s"),
        ("entropy", "entropy_bits", lambda row: True, "entropy_validation", "Shannon entropy across source distributions", "Bits"),
        ("DAI", "score", lambda row: True, "dai_validation", "Defense Amplification Index oracle comparison", "Index points (0–100)"),
    ]
    for family, measurement, keep, name, title, ylabel in subsets:
        rows = [row for row in maths if row["family"] == family and row["metric"] == measurement and keep(row)]
        actual = [float(row["actual"]) for row in rows]
        expected = [float(row["expected"]) for row in rows]
        fig, ax = plt.subplots(figsize=(8.8, 4.4))
        axis = list(range(len(rows)))
        ax.plot(axis, expected, "-o", label="Independent reference", color=palette[0])
        ax.plot(axis, actual, "x", markersize=8, label="NetAegis", color=palette[2])
        ax.set_xticks(axis, [row["case"].removeprefix("only_").replace("_pressure", "").replace("canonical:", "Window ") for row in rows],
                      rotation=30 if len(rows) > 5 else 0, ha="right" if len(rows) > 5 else "center")
        ax.set(title=title, ylabel=ylabel)
        ax.legend(loc="best")
        save(fig, name, "Source: FORMULA_VALIDATION.csv.")

    rows = [row for row in detection if row["cohort"] == "principal" and row["profile"] in modes]
    guardian = next(row for row in rows if row["profile"] == "C_guardian")
    cells = [[int(guardian["tn"]), int(guardian["fp"])], [int(guardian["fn"]), int(guardian["tp"])]]
    fig, ax = plt.subplots(figsize=(5, 4))
    ax.imshow(cells, cmap="Blues", vmin=0, vmax=max(map(max, cells)))
    for i, row in enumerate(cells):
        for j, value in enumerate(row):
            ax.text(j, i, value, ha="center", va="center", color="white" if value > 42 else "#132d46", fontsize=19)
    ax.set_xticks([0, 1], ["Normal", "Attack"])
    ax.set_yticks([0, 1], ["Benign", "Attack"])
    ax.set(title="Guardian · principal synthetic windows", xlabel="Predicted", ylabel="Independent label")
    save(fig, "confusion_matrix", f"Source: detection_metrics.csv · {guardian['windows']} windows, not attack incidents.")

    fig, ax = plt.subplots(figsize=(8, 4))
    metrics = ["accuracy", "precision", "recall", "false_positive_rate"]
    for i, row in enumerate(rows):
        ax.bar([j + (i - 1)*.24 for j in range(len(metrics))], [float(row[key]) * 100 for key in metrics],
               .22, label=mode_labels[i], color=palette[i])
    ax.set_xticks(range(4), ["Accuracy", "Precision", "Recall", "False positive rate"])
    ax.set(title="Paired synthetic detection results", ylabel="Percent", ylim=(0, 112))
    ax.legend(loc="upper left", ncol=3)
    save(fig, "detection_comparison", "Source: detection_metrics.csv · independently designed fixtures, 10 paired repetitions in the reference run.")

    for metric, name, title, ylabel in [
        ("cpu_ms", "cpu_comparison", "Python process CPU time per evaluated trace", "Milliseconds"),
        ("rss_mib", "memory_comparison", "Resident memory across paired traces", "MiB"),
        ("decision_ms", "mitigation_latency", "Mitigation policy decision processing time", "Milliseconds"),
    ]:
        fig, ax = plt.subplots(figsize=(7, 4))
        values = [next(row for row in aggregate if row["metric"] == metric and row["profile"] == profile) for profile in modes]
        ax.bar(mode_labels, [float(row["mean"]) for row in values], color=palette,
               yerr=[float(row["sd"]) for row in values], capsize=5)
        ax.set(title=title, ylabel=ylabel)
        save(fig, name, "Source: aggregate_results.csv · mean ± sample SD across paired repetitions.")

    fig, ax = plt.subplots(figsize=(8, 4))
    for index, key in enumerate(("blocks", "rate_limit_decisions", "full_evidence_records", "duplicate_alerts")):
        values = [next(row for row in aggregate if row["metric"] == key and row["profile"] == profile) for profile in modes]
        ax.bar([index + (i - 1) * .23 for i in range(3)], [float(row["mean"]) for row in values], .22,
               color=palette)
    for label, color in zip(mode_labels, palette, strict=True):
        ax.bar([], [], color=color, label=label)
    ax.set_xticks(range(4), ["Dry-run blocks", "Rate-policy decisions", "Full evidence records", "Duplicate alerts"], rotation=12)
    ax.set(title="Defensive work proxies per evaluated trace", ylabel="Mean count")
    ax.legend()
    save(fig, "defense_workload", "Source: aggregate_results.csv · action counts do not measure successful kernel enforcement.")

    points = [row for row in raw if row["profile"] == "C_guardian" and row["repetition"] == "0"]
    fig, (a, b) = plt.subplots(2, 1, figsize=(8.5, 5.6), sharex=True)
    trace = [int(row["trace_second"]) for row in points]
    a.plot(trace, [float(row["dai"]) for row in points], "-o", markersize=2, color=palette[1])
    for value in (30, 40, 70):
        a.axhline(value, linestyle=":", linewidth=.8, color="#6c7c88")
    state_map = {"NORMAL": 0, "WATCH": 1, "GUARDED": 2, "RECOVERY": 3}
    b.step(trace, [state_map[row["guardian_state"]] for row in points], where="post", color=palette[2])
    b.set_yticks(list(state_map.values()), list(state_map))
    a.set(title="Guardian response to one paired trace", ylabel="DAI points")
    b.set(xlabel="Synthetic observation clock (s)", ylabel="State")
    transitions = [row for row in states if row["profile"] == "C_guardian" and row["repetition"] == "0"]
    for transition in transitions:
        b.axvline(int(transition["trace_second"]), linestyle=":", color="#6c7c88", linewidth=.7)
    save(fig, "guardian_state_timeline", "Sources: raw_results.csv and guardian_transitions.csv · simulated clock.")

    recovery = [row for row in aggregate if row["metric"] == "recovery_trace_seconds" and row["observations"] != "0"]
    if recovery:
        fig, ax = plt.subplots(figsize=(8.8, 4.5))
        labels = [row["profile"].removeprefix("C_").replace("_", " ") for row in recovery]
        bar = ax.bar(labels, [float(row["mean"]) for row in recovery], color=palette[1])
        ax.bar_label(bar, [f"{float(row['mean']):g} s" for row in recovery], padding=3, fontsize=9)
        ax.tick_params(axis="x", labelrotation=20)
        ax.set(title="Recovery time for activated configurations", ylabel="Synthetic seconds",
               ylim=(0, max(float(row["mean"]) for row in recovery) + 6))
        save(fig, "recovery_comparison", "Source: aggregate_results.csv · a state already NORMAL is omitted, not assigned zero recovery time.")


if __name__ == "__main__":
    run(Path(sys.argv[1]))
