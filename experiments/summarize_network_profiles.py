import argparse
import csv
import json
from pathlib import Path


def load(path):
    with open(path, encoding="utf-8") as file:
        return json.load(file)


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument("--baseline", required=True)
    parser.add_argument("--national", required=True)
    parser.add_argument("--international", required=True)
    parser.add_argument(
        "--international-one-failure",
        required=True,
    )
    parser.add_argument(
        "--output-dir",
        default="results",
    )

    args = parser.parse_args()

    inputs = [
        (
            "Proxy baseline",
            0,
            0,
            0,
            load(args.baseline),
        ),
        (
            "National profile",
            25,
            5,
            0,
            load(args.national),
        ),
        (
            "International profile",
            90,
            25,
            0,
            load(args.international),
        ),
        (
            "International plus one failure",
            90,
            25,
            1,
            load(
                args.international_one_failure
            ),
        ),
    ]

    baseline = inputs[0][4]
    rows = []

    for (
        scenario,
        directional_latency,
        jitter,
        failed_validators,
        summary,
    ) in inputs:
        throughput = summary[
            "throughput_requests_per_second"
        ]

        mean_latency = summary[
            "mean_client_latency_ms"
        ]

        rows.append(
            {
                "scenario": scenario,
                "directional_latency_ms": (
                    directional_latency
                ),
                "jitter_ms": jitter,
                "failed_validators": (
                    failed_validators
                ),
                "requests": summary["requests"],
                "commit_rate": (
                    summary["commit_rate"]
                ),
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
                "throughput_change_percent": (
                    (
                        throughput
                        / baseline[
                            "throughput_requests_per_second"
                        ]
                    )
                    - 1
                )
                * 100,
                "mean_latency_change_percent": (
                    (
                        mean_latency
                        / baseline[
                            "mean_client_latency_ms"
                        ]
                    )
                    - 1
                )
                * 100,
            }
        )

    output_dir = Path(args.output_dir)
    output_dir.mkdir(
        parents=True,
        exist_ok=True,
    )

    csv_path = (
        output_dir
        / "network_profile_comparison.csv"
    )

    json_path = (
        output_dir
        / "network_profile_comparison.json"
    )

    markdown_path = (
        output_dir
        / "network_profile_table.md"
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

    lines = [
        "| Scenario | Failed validators | "
        "Commit rate | Throughput (req/s) | "
        "Mean latency (ms) | P95 (ms) |",
        "|---|---:|---:|---:|---:|---:|",
    ]

    for row in rows:
        lines.append(
            f"| {row['scenario']} "
            f"| {row['failed_validators']} "
            f"| {row['commit_rate']:.3f} "
            f"| {row['throughput_requests_per_second']:.2f} "
            f"| {row['mean_latency_ms']:.2f} "
            f"| {row['p95_latency_ms']:.2f} |"
        )

    markdown_path.write_text(
        "\n".join(lines) + "\n",
        encoding="utf-8",
    )

    print("\n".join(lines))

    print("\nCHANGES RELATIVE TO PROXY BASELINE")

    for row in rows[1:]:
        print(
            row["scenario"],
            f"throughput={row['throughput_change_percent']:.2f}%",
            f"mean_latency={row['mean_latency_change_percent']:.2f}%",
        )

    print("\nSAVED:")
    print(csv_path)
    print(json_path)
    print(markdown_path)


if __name__ == "__main__":
    main()
