"""Generate publication tables from the archived reviewer-revision aggregates.

Usage: python generate_tables.py /path/to/results/reviewer_revision
Only standard-library JSON and pathlib are needed.
"""
import argparse
import json
from pathlib import Path


def fmt(row, key, precision=2):
    mean = row[key + "_mean"]
    lower, upper = row[key + "_ci95_lower"], row[key + "_ci95_upper"]
    return f"{mean:.{precision}f} [{lower:.{precision}f}, {upper:.{precision}f}]"


def table(path, caption, label, columns, header, rows, footnote=None):
    lines = [r"\begin{table}[htbp]", r"\centering\small", r"\caption{\rev{" + caption + "}}", r"\label{" + label + "}", r"\revisioncolor", r"\setlength{\tabcolsep}{3.3pt}", r"\begin{adjustbox}{max width=\linewidth}", r"\begin{tabular}{" + columns + "}", r"\toprule", " & ".join(header) + r" \\", r"\midrule"]
    for row in rows:
        if row is None:
            lines.append(r"\addlinespace")
        else:
            lines.append(" & ".join(map(str, row)) + r" \\")
    lines += [r"\bottomrule", r"\end{tabular}", r"\end{adjustbox}"]
    if footnote:
        lines.append(r"\par\smallskip\footnotesize " + footnote)
    lines.append(r"\end{table}")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("results", type=Path)
    args = parser.parse_args()
    out = Path(__file__).resolve().parent / "sections"
    out.mkdir(parents=True, exist_ok=True)
    source = args.results / "benchmarks"
    records = {row["name"]: row for row in json.loads((source / "benchmark_aggregate.json").read_bytes())}
    verifications = {row["profile"]: row for row in json.loads((source / "verification_aggregate.json").read_bytes())}
    basic_rows, network_rows, fault_rows, verification_rows = [], [], [], []
    for index, (mode, title) in enumerate([("issuer-only", "Issuer-only"), ("equal-quorum", "Equal 3/4"), ("mandatory-quorum", "Mandatory 3/4")]):
        if index:
            basic_rows.append(None)
        for i, c in enumerate([1, 10, 20]):
            row = records[f"direct-{mode}-c{c}"]
            basic_rows.append([title if not i else "", c, f'{row["total_committed"]}/{row["total_requests"]}', fmt(row, "committed_requests_per_second"), fmt(row, "mean_latency_ms"), fmt(row, "p95_latency_ms")])
        row = verifications[mode]
        verification_rows.append([title, f'{row["total_valid"]}/{row["total_verifications"]}', fmt(row, "throughput_per_second"), fmt(row, "mean_latency_ms", 3), fmt(row, "p95_latency_ms", 3)])
    header = [r"\textbf{Profile}", r"\textbf{Clients}", r"\textbf{Commit count}", r"\shortstack[c]{\textbf{Commit/s}\\\textbf{[95\% CI]}}", r"\shortstack[c]{\textbf{Mean ms}\\\textbf{[95\% CI]}}", r"\shortstack[c]{\textbf{P95 ms}\\\textbf{[95\% CI]}}"]
    table(out / "table_matched.tex", r"Matched direct baselines and concurrent load: means and 95\% confidence intervals (five trials per condition).", "tab:concurrency-results", "lrrrrr", header, basic_rows)
    for index, (profile, label) in enumerate([("proxy-local", "No injected delay"), ("national", "National"), ("international", "International")]):
        if index:
            network_rows.append(None)
        for i, c in enumerate([1, 5, 10, 20]):
            row = records[f"{profile}-c{c}"]
            network_rows.append([label if not i else "", c, f'{row["total_committed"]}/{row["total_requests"]}', fmt(row, "committed_requests_per_second"), fmt(row, "mean_latency_ms"), fmt(row, "p95_latency_ms")])
    table(out / "table_network.tex", r"Controlled response delays under mandatory quorum: means and 95\% confidence intervals (five trials per condition).", "tab:network-results", "lrrrrr", header, network_rows)
    for code, label in [("optional-down", "Industry blocked"), ("mandatory-down", "Federal blocked"), ("two-down", "Two optional blocked"), ("loss-20pct", r"20\% response loss")]:
        row = records[f"international-{code}-c10"]
        fault_rows.append([label, f'{row["total_committed"]}/{row["total_requests"]}', fmt(row, "attempted_requests_per_second"), fmt(row, "committed_requests_per_second"), fmt(row, "mean_latency_ms"), fmt(row, "p95_latency_ms")])
    table(out / "table_network_fault.tex", r"International response faults with ten concurrent clients: means and 95\% confidence intervals (five trials per condition).", "tab:network-fault-results", "lrrrrr", [r"\textbf{Condition}", r"\textbf{Committed}", r"\shortstack[c]{\textbf{Response/s}\\\textbf{[95\% CI]}}", *header[3:]], fault_rows)
    table(out / "table_verification.tex", r"Matched offline verification: means and 95\% confidence intervals (five batches of 100 credentials per mode).", "tab:credential-results", "lrrrr", [r"\textbf{Profile}", r"\textbf{Valid/total}", r"\shortstack[c]{\textbf{Verifications/s}\\\textbf{[95\% CI]}}", *header[4:]], verification_rows)


if __name__ == "__main__":
    main()
