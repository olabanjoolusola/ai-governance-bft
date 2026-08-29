import json
from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np
import pandas as pd


RESULTS_DIR = Path("results")
FIGURE_DIR = RESULTS_DIR / "figures"
FIGURE_DIR.mkdir(
    parents=True,
    exist_ok=True,
)

plt.rcParams.update(
    {
        "font.family": "DejaVu Sans",
        "font.size": 10,
        "axes.titlesize": 12,
        "axes.labelsize": 10,
        "legend.fontsize": 9,
        "figure.dpi": 120,
        "savefig.dpi": 300,
        "axes.spines.top": False,
        "axes.spines.right": False,
    }
)

COLORS = {
    "blue": "#264653",
    "green": "#2A9D8F",
    "yellow": "#E9C46A",
    "orange": "#F4A261",
    "red": "#E76F51",
}


def save_figure(fig, name):
    png_path = FIGURE_DIR / f"{name}.png"
    pdf_path = FIGURE_DIR / f"{name}.pdf"

    fig.savefig(
        png_path,
        dpi=300,
        bbox_inches="tight",
    )

    fig.savefig(
        pdf_path,
        bbox_inches="tight",
    )

    print("SAVED:", png_path)
    print("SAVED:", pdf_path)


def plot_fault_tolerance():
    data = pd.read_csv(
        RESULTS_DIR
        / "distributed_scenario_comparison.csv"
    )

    labels = [
        "0 unavailable",
        "1 unavailable",
        "2 unavailable",
    ]

    x = np.arange(len(data))

    fig, axes = plt.subplots(
        1,
        2,
        figsize=(9.5, 3.8),
    )

    colors = [
        COLORS["green"],
        COLORS["yellow"],
        COLORS["red"],
    ]

    axes[0].bar(
        x,
        data["commit_rate"],
        color=colors,
        width=0.65,
    )

    axes[0].set_xticks(x, labels)
    axes[0].set_ylim(0, 1.08)
    axes[0].set_ylabel("Commit rate")
    axes[0].set_title(
        "Consensus outcome under validator failures"
    )

    for index, value in enumerate(
        data["commit_rate"]
    ):
        axes[0].text(
            index,
            value + 0.025,
            f"{value:.2f}",
            ha="center",
        )

    axes[1].bar(
        x,
        data[
            "throughput_requests_per_second"
        ],
        color=colors,
        width=0.65,
    )

    axes[1].set_xticks(x, labels)
    axes[1].set_ylabel("Throughput (requests/s)")
    axes[1].set_title(
        "Processing throughput"
    )

    for index, value in enumerate(
        data[
            "throughput_requests_per_second"
        ]
    ):
        axes[1].text(
            index,
            value + 2,
            f"{value:.1f}",
            ha="center",
        )

    fig.tight_layout()
    save_figure(
        fig,
        "distributed_fault_tolerance",
    )
    plt.close(fig)


def plot_network_profiles():
    data = pd.read_csv(
        RESULTS_DIR
        / "network_profile_comparison.csv"
    )

    labels = [
        "Baseline",
        "National",
        "International",
        "International\n+ one failure",
    ]

    x = np.arange(len(data))

    fig, axes = plt.subplots(
        1,
        2,
        figsize=(10, 3.9),
    )

    colors = [
        COLORS["green"],
        COLORS["yellow"],
        COLORS["orange"],
        COLORS["red"],
    ]

    axes[0].bar(
        x,
        data["mean_latency_ms"],
        color=colors,
        width=0.65,
    )

    axes[0].plot(
        x,
        data["p95_latency_ms"],
        color=COLORS["blue"],
        marker="o",
        linewidth=1.8,
        label="P95 latency",
    )

    axes[0].set_xticks(x, labels)
    axes[0].set_ylabel("Latency (ms)")
    axes[0].set_title(
        "Controlled network latency"
    )
    axes[0].legend(frameon=False)

    axes[1].bar(
        x,
        data[
            "throughput_requests_per_second"
        ],
        color=colors,
        width=0.65,
    )

    axes[1].set_xticks(x, labels)
    axes[1].set_ylabel("Throughput (requests/s)")
    axes[1].set_title(
        "Throughput under network degradation"
    )

    fig.tight_layout()
    save_figure(
        fig,
        "controlled_network_profiles",
    )
    plt.close(fig)


def plot_concurrency():
    with open(
        RESULTS_DIR
        / "concurrent_benchmark_summary.json",
        encoding="utf-8",
    ) as file:
        data = pd.DataFrame(json.load(file))

    fig, axis_left = plt.subplots(
        figsize=(6.8, 4.1)
    )

    axis_right = axis_left.twinx()

    throughput_line = axis_left.plot(
        data["concurrency"],
        data[
            "throughput_requests_per_second"
        ],
        color=COLORS["green"],
        marker="o",
        linewidth=2,
        label="Throughput",
    )

    latency_line = axis_right.plot(
        data["concurrency"],
        data["mean_latency_ms"],
        color=COLORS["red"],
        marker="s",
        linewidth=2,
        label="Mean latency",
    )

    p95_line = axis_right.plot(
        data["concurrency"],
        data["p95_latency_ms"],
        color=COLORS["orange"],
        marker="^",
        linestyle="--",
        linewidth=1.8,
        label="P95 latency",
    )

    axis_left.set_xlabel(
        "Concurrent governance requests"
    )

    axis_left.set_ylabel(
        "Throughput (requests/s)",
        color=COLORS["green"],
    )

    axis_right.set_ylabel(
        "Latency (ms)",
        color=COLORS["red"],
    )

    axis_left.set_xticks(
        data["concurrency"]
    )

    lines = (
        throughput_line
        + latency_line
        + p95_line
    )

    axis_left.legend(
        lines,
        [
            line.get_label()
            for line in lines
        ],
        frameon=False,
        loc="upper left",
    )

    axis_left.set_title(
        "Concurrency, throughput and latency"
    )

    fig.tight_layout()
    save_figure(
        fig,
        "concurrent_load_scaling",
    )
    plt.close(fig)


def main():
    plot_fault_tolerance()
    plot_network_profiles()
    plot_concurrency()

    print(
        "\nAll deployment figures generated."
    )


if __name__ == "__main__":
    main()
