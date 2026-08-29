import argparse
import csv
import json
from pathlib import Path


def load_summary(path):
    with open(path, encoding="utf-8") as file:
        return json.load(file)


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument("--healthy", required=True)
    parser.add_argument("--one-failure", required=True)
    parser.add_argument("--two-failures", required=True)
    parser.add_argument("--output-dir", default="results")

    args = parser.parse_args()

    scenarios = [
        (
            "All four validators available",
            0,
            load_summary(args.healthy),
        ),
        (
            "One validator unavailable",
            1,
            load_summary(args.one_failure),
        ),
        (
            "Two validators unavailable",
            2,
            load_summary(args.two_failures),
        ),
    ]

    healthy = scenarios[0][2]
    rows = []

    for name, unavailable, summary in scenarios:
        throughput = summary[
            "throughput_requests_per_second"
        ]
        mean_latency = summary[
            "mean_client_latency_ms"
        ]

        rows.append(
            {
                "scenario": name,
                "unavailable_validators": unavailable,
                "requests": summary["requests"],
                "committed": summary["committed"],
                "commit_rate": summary["commit_rate"],
                "throughput_requests_per_second": (
                    throughput
                ),
                "mean_latency_ms": mean_latency,
                "median_latency_ms": summary[
                    "median_client_latency_ms"
                ],
                "p95_latency_ms": summary[
                    "p95_client_latency_ms"
                ],
                "maximum_latency_ms": summary[
                    "maximum_client_latency_ms"
                ],
                "throughput_change_percent": (
                    (
                        throughput
                        / healthy[
                            "throughput_requests_per_second"
                        ]
                    )
                    - 1
                )
                * 100,
                "mean_latency_change_percent": (
                    (
                        mean_latency
                        / healthy[
                            "mean_client_latency_ms"
                        ]
                    )
                    - 1
                )
                * 100,
            }
        )

    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    csv_path = (
        output_dir
        / "distributed_scenario_comparison.csv"
    )

    json_path = (
        output_dir
        / "distributed_scenario_comparison.json"
    )

    markdown_path = (
        output_dir
        / "distributed_scenario_table.md"
    )

    with csv_path.open(
        "w",
        newline="",
        encoding="utf-8",
    ) as file:
        writer = csv.DictWriter(
            file,
            fieldnames=list(rows[0].keys()),
        )
        writer.writeheader()
        writer.writerows(rows)

    with json_path.open(
        "w",
        encoding="utf-8",
    ) as file:
        json.dump(rows, file, indent=2)

    markdown_lines = [
        "| Scenario | Unavailable | Commit rate | "
        "Throughput (req/s) | Mean latency (ms) | "
        "Median (ms) | P95 (ms) |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]

    for row in rows:
        markdown_lines.append(
            f"| {row['scenario']} "
            f"| {row['unavailable_validators']} "
            f"| {row['commit_rate']:.3f} "
            f"| {row['throughput_requests_per_second']:.2f} "
            f"| {row['mean_latency_ms']:.2f} "
            f"| {row['median_latency_ms']:.2f} "
            f"| {row['p95_latency_ms']:.2f} |"
        )

    markdown_path.write_text(
        "\n".join(markdown_lines) + "\n",
        encoding="utf-8",
    )

    print("\n".join(markdown_lines))

    one_failure = rows[1]

    print(
        "\nONE-FAILURE EFFECT:"
    )

    print(
        "Throughput change: "
        f"{one_failure['throughput_change_percent']:.2f}%"
    )

    print(
        "Mean-latency change: "
        f"{one_failure['mean_latency_change_percent']:.2f}%"
    )

    print("\nSAVED:")
    print(csv_path)
    print(json_path)
    print(markdown_path)


if __name__ == "__main__":
    main()
