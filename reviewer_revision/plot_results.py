"""Generate journal-ready figures and table fragments from measured records."""

import argparse
from pathlib import Path
import json
import math

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np


COLORS = {"issuer-only": "#426B95", "equal-quorum": "#B67B25", "mandatory-quorum": "#167B70", "proxy-local": "#426B95", "national": "#B67B25", "international": "#167B70"}
MARKERS = ["o", "s", "^"]
plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 10, "axes.spines.top": False, "axes.spines.right": False, "axes.grid": True, "grid.alpha": .22, "axes.axisbelow": True, "legend.frameon": False, "pdf.fonttype": 42, "ps.fonttype": 42, "savefig.bbox": "tight"})


def save(figure, output, name):
    figure.savefig(output / f"{name}.png", dpi=300, facecolor="white", bbox_inches="tight", pad_inches=.12)
    figure.savefig(output / f"{name}.pdf", facecolor="white", bbox_inches="tight", pad_inches=.12)
    plt.close(figure)


def line_panels(rows, family, series, output, name):
    figure, axes = plt.subplots(1, 2, figsize=(12, 4.5), layout="constrained")
    for ax, metric, label in zip(axes, ["committed_requests_per_second", "p95_latency_ms"], ["Committed requests / second", "95th-percentile client latency (ms)"]):
        for j, (key, display) in enumerate(series):
            chosen = sorted([row for row in rows if row["family"] == family and (row["profile"] == key if family == "matched-baseline" else row["name"].rsplit("-c", 1)[0] == key)], key=lambda row: row["concurrency"])
            if not chosen:
                continue
            x = [row["concurrency"] for row in chosen]
            y = [row[metric + "_mean"] for row in chosen]
            low = [v - row[metric + "_ci95_lower"] for v, row in zip(y, chosen)]
            high = [row[metric + "_ci95_upper"] - v for v, row in zip(y, chosen)]
            ax.errorbar(x, y, yerr=[low, high], marker=MARKERS[j], linewidth=1.9, markersize=6, capsize=3, color=COLORS[key], label=display)
        ax.set_xlabel("Concurrent clients")
        ax.set_ylabel(label)
        ax.set_xticks(sorted({row["concurrency"] for row in rows if row["family"] == family}))
        ax.set_ylim(bottom=0)
    axes[0].legend(loc="upper right" if family == "network" else "best", fontsize=9)
    axes[0].set_title("(a) Successful throughput", loc="left", fontsize=11, fontweight="bold")
    axes[1].set_title("(b) Tail latency", loc="left", fontsize=11, fontweight="bold")
    save(figure, output, name)


def availability(rows, output):
    mapping = [
        ("direct-equal-quorum-c1", "Equal: all available"), ("equal-one-down-c1", "Equal: federal down"), ("equal-two-down-c1", "Equal: two down"),
        ("international-c10", "Mandatory: all, delayed"), ("international-optional-down-c10", "Mandatory: optional down"), ("international-mandatory-down-c10", "Mandatory: federal down"), ("international-two-down-c10", "Mandatory: two down"), ("international-loss-20pct-c10", "Mandatory: 20% response loss"),
    ]
    lookup = {row["name"]: row for row in rows}
    y = [lookup[key]["total_committed"] / lookup[key]["total_requests"] * 100 for key, _ in mapping]
    counts = [f'{lookup[key]["total_committed"]}/{lookup[key]["total_requests"]}' for key, _ in mapping]
    fig, ax = plt.subplots(figsize=(11, 5.3), layout="constrained")
    bars = ax.barh(range(len(y)), y, color=[COLORS["equal-quorum"]] * 3 + [COLORS["mandatory-quorum"]] * 5, height=.58)
    ax.set_yticks(range(len(y)), [label for _, label in mapping])
    ax.invert_yaxis()
    ax.set_xlim(0, 117)
    ax.set_xlabel("Committed requests (%)")
    ax.xaxis.set_major_locator(plt.MultipleLocator(20))
    ax.grid(False, axis="y")
    for bar, text in zip(bars, counts):
        ax.text(bar.get_width() + 1.5, bar.get_y() + bar.get_height()/2, text, va="center", fontsize=9)
    save(fig, output, "revision_policy_availability")


def verification(summary, output):
    choices = ["issuer-only", "equal-quorum", "mandatory-quorum"]
    lookup = {row["profile"]: row for row in summary}
    x = np.arange(len(choices))
    fig, axes = plt.subplots(1, 2, figsize=(10.7, 4.2), layout="constrained")
    for ax, metric, ylabel in ((axes[0], "throughput_per_second", "Verified credentials / second"), (axes[1], "mean_latency_ms", "Mean verification latency (ms)")):
        values = [lookup[key][metric + "_mean"] for key in choices]
        low = [value - lookup[key][metric + "_ci95_lower"] for value, key in zip(values, choices)]
        high = [lookup[key][metric + "_ci95_upper"] - value for value, key in zip(values, choices)]
        ax.bar(x, values, yerr=[low, high], color=[COLORS[key] for key in choices], capsize=4, width=.6, error_kw={"elinewidth": 1.0})
        ax.set_xticks(x, ["Issuer\nonly", "Equal\nquorum", "Mandatory\nquorum"])
        ax.set_ylabel(ylabel)
        ax.set_ylim(bottom=0)
        ax.grid(False, axis="x")
        for i, value in enumerate(values):
            ax.annotate(f"{value:,.0f}" if metric.startswith("throughput") else f"{value:.2f}", (i, value + high[i]), xytext=(0, 5), textcoords="offset points", ha="center", fontsize=9)
        ax.margins(y=.16)
    save(fig, output, "revision_offline_verification")


def comparison_table(rows, family):
    captions = {"matched-baseline": "Matched issuer-only and multi-reviewer baselines", "network": "Concurrent controlled-network response-delay profiles", "availability": "Equal-quorum reviewer-process availability", "network-fault": "Mandatory-review response-loss and unavailability profiles"}
    lines = [r"\begin{table}[htbp]", r"\centering", r"\small", r"\caption{" + captions[family] + r": mean and 95\% confidence interval across five runs.}", r"\label{tab:revision-" + family + "}", r"\resizebox{\linewidth}{!}{%", r"\begin{tabular}{lrrrr}", r"\hline", r"Configuration & Clients & Commit count & Commit/s [95\% CI] & Mean latency (ms) [95\% CI] \\", r"\hline"]
    for row in sorted([r for r in rows if r["family"] == family], key=lambda r: (r["name"].rsplit("-c",1)[0], r["concurrency"])):
        label = row["name"].rsplit("-c", 1)[0].replace("direct-", "").replace("-", " ")
        def v(metric):
            return f'{row[metric+"_mean"]:.2f} [{row[metric+"_ci95_lower"]:.2f}, {row[metric+"_ci95_upper"]:.2f}]'
        lines.append(f'{label} & {row["concurrency"]} & {row["total_committed"]}/{row["total_requests"]} & {v("committed_requests_per_second")} & {v("mean_latency_ms")} \\\\')
    lines += [r"\hline", r"\end{tabular}}", r"\end{table}"]
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--benchmarks", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    rows = json.loads((args.benchmarks / "benchmark_aggregate.json").read_text())
    verification_rows = json.loads((args.benchmarks / "verification_aggregate.json").read_text())
    line_panels(rows, "matched-baseline", [("issuer-only", "Issuer-only baseline"), ("equal-quorum", "Equal 3 of 4"), ("mandatory-quorum", "3 of 4 + mandatory roles")], args.output, "revision_matched_baselines")
    line_panels(rows, "network", [("proxy-local", "No injected delay"), ("national", "60 ± 10 ms"), ("international", "220 ± 30 ms")], args.output, "revision_concurrent_network")
    availability(rows, args.output)
    verification(verification_rows, args.output)
    for family in ("matched-baseline", "network", "network-fault", "availability"):
        (args.output / (family.replace("-", "_") + "_table.tex")).write_text(comparison_table(rows, family), encoding="utf-8")


if __name__ == "__main__":
    main()
