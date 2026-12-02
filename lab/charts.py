"""Plot the randomized window and Guardian workload evidence with Matplotlib."""

import argparse
from collections import Counter
import csv
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt


def read(folder, name):
    with (folder / f"{name}.csv").open(newline="") as source:
        return list(csv.DictReader(source))


def plot(synthetic, guardian):
    plt.rcParams.update({"axes.spines.top": False, "axes.spines.right": False, "font.size": 10})
    enabled = lambda row: row["guardian_enabled"] == "True"

    pooled = next(row for row in read(synthetic, "confusion_matrix") if enabled(row) and row["run"] == "pooled")
    matrix = [[int(pooled["tn"]), int(pooled["fp"])], [int(pooled["fn"]), int(pooled["tp"])]]
    fig, ax = plt.subplots(figsize=(5.6, 4.5), layout="constrained")
    ax.imshow(matrix, cmap="Blues", vmin=0, vmax=max(map(max, matrix)))
    for i, row in enumerate(matrix):
        for j, value in enumerate(row):
            ax.text(j, i, value, ha="center", va="center", fontsize=20, color="white" if value > 40 else "#162c41")
    ax.set_xticks([0, 1], ["Normal", "Alert"])
    ax.set_yticks([0, 1], ["Benign", "Attack"])
    ax.set(title=f"Randomized synthetic detection · {pooled['windows']} windows", xlabel="Prediction", ylabel="Independent label")
    fig.savefig(synthetic / "confusion_matrix.png", dpi=170)
    plt.close(fig)

    scored = [row for row in read(synthetic, "scored_windows") if enabled(row)]
    counts = Counter((row["truth_label"], row["ground_truth_attack"] == row["predicted_attack"]) for row in scored)
    items = sorted({label for label, _ in counts})
    fig, ax = plt.subplots(figsize=(8, 5.5), layout="constrained")
    right = [counts[item, True] for item in items]
    wrong = [counts[item, False] for item in items]
    ax.barh([item.replace("_", " ") for item in items], right, color="#2c7782", label="Correct binary prediction")
    ax.barh([item.replace("_", " ") for item in items], wrong, left=right, color="#b45331", label="Binary error")
    ax.set(title="Detection outcomes across independent fixture labels", xlabel="Observation windows")
    ax.legend(loc="lower right", bbox_to_anchor=(1, 1.015), ncols=2, frameon=False)
    fig.savefig(synthetic / "fixture_outcomes.png", dpi=170)
    plt.close(fig)

    fig, (ax, state_ax) = plt.subplots(2, 1, sharex=True, figsize=(9, 5.8), layout="constrained")
    resources = read(guardian, "resource_measurements")
    states = read(guardian, "guardian_transitions")
    mapping = {state: idx for idx, state in enumerate(("NORMAL", "WATCH", "GUARDED", "RECOVERY"))}
    for enabled_name, color in (("True", "#176580"), ("False", "#bb5838")):
        profile = [row for row in resources if row["guardian_enabled"] == enabled_name]
        label = "Enabled" if enabled_name == "True" else "Disabled"
        ax.plot([float(row["state_driver"]) for row in profile], color=color, label=label, linewidth=1.1)
        profile_states = [row for row in states if row["guardian_enabled"] == enabled_name]
        state_ax.step(range(len(profile_states)), [mapping[row["to_state"]] for row in profile_states],
                      where="post", color=color, label=label, linewidth=1.3,
                      linestyle="-" if enabled_name == "True" else "--")
    for level in (30, 40, 70):
        ax.axhline(level, color="#8b939d", linestyle=":", linewidth=0.8)
        ax.text(1, level + .5, str(level), color="#5b6572")
    ax.set_ylim(0, 76)
    ax.set(title="Guardian response to a measured offline queue workload", ylabel="State driver (0–100)")
    ax.legend(frameon=False)
    state_ax.set_yticks(list(mapping.values()), list(mapping))
    state_ax.set(xlabel="Observation window index", ylabel="Guardian state")
    fig.savefig(guardian / "guardian_timeline.png", dpi=170)
    plt.close(fig)

    fig, axes = plt.subplots(3, 1, sharex=True, figsize=(9, 6.5), layout="constrained")
    for axis, metric, label in zip(axes, ("queue_size", "host_cpu_pct", "process_rss_mb"),
                                   ("Pending observations", "Host CPU (%)", "Process RSS (MiB)"), strict=True):
        for enabled_name, color in (("True", "#176580"), ("False", "#bb5838")):
            data = [float(row[metric]) for row in resources if row["guardian_enabled"] == enabled_name]
            axis.plot(data, label="Enabled" if enabled_name == "True" else "Disabled", color=color, linewidth=1)
        axis.set_ylabel(label)
    axes[0].set_title("Measured resource use during the Guardian workload")
    axes[0].legend(frameon=False)
    axes[-1].set_xlabel("Observation window index")
    fig.savefig(guardian / "guardian_resources.png", dpi=170)
    plt.close(fig)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("synthetic", type=Path)
    cli.add_argument("guardian", type=Path)
    args = cli.parse_args()
    plot(args.synthetic, args.guardian)
