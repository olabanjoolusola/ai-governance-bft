import argparse
import csv
import json
import statistics
import time
import uuid
from pathlib import Path

import httpx


def percentile(values, probability):
    ordered = sorted(values)

    if not ordered:
        return 0.0

    position = (len(ordered) - 1) * probability
    lower = int(position)
    upper = min(lower + 1, len(ordered) - 1)
    fraction = position - lower

    return (
        ordered[lower] * (1 - fraction)
        + ordered[upper] * fraction
    )


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--url",
        default=(
            "http://governance-coordinator:"
            "8080/governance/submit"
        ),
    )

    parser.add_argument(
        "--request-file",
        default="evidence/governance_request.json",
    )

    parser.add_argument(
        "--requests",
        type=int,
        default=20,
    )

    parser.add_argument(
        "--output-dir",
        default="results",
    )

    args = parser.parse_args()

    with open(
        args.request_file,
        encoding="utf-8",
    ) as file:
        base_request = json.load(file)

    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    experiment_id = (
        "distributed-"
        + time.strftime("%Y%m%d-%H%M%S")
    )

    rows = []
    wall_start = time.perf_counter()

    with httpx.Client(timeout=15.0) as client:
        for index in range(args.requests):
            request = dict(base_request)
            request["request_id"] = (
                f"{experiment_id}-{index:04d}-"
                f"{uuid.uuid4().hex[:8]}"
            )

            start = time.perf_counter()

            try:
                response = client.post(
                    args.url,
                    json=request,
                )

                elapsed_ms = (
                    time.perf_counter() - start
                ) * 1000

                response.raise_for_status()
                result = response.json()

                row = {
                    "experiment_id": experiment_id,
                    "request_number": index,
                    "request_id": request["request_id"],
                    "http_status": response.status_code,
                    "committed": result["committed"],
                    "valid_votes": result["valid_votes"],
                    "approvals": result["approvals"],
                    "rejections": result["rejections"],
                    "unreachable_validators": (
                        result["unreachable_validators"]
                    ),
                    "client_latency_ms": elapsed_ms,
                    "coordinator_latency_ms": (
                        result["total_latency_ms"]
                    ),
                }

            except Exception as exc:
                elapsed_ms = (
                    time.perf_counter() - start
                ) * 1000

                row = {
                    "experiment_id": experiment_id,
                    "request_number": index,
                    "request_id": request["request_id"],
                    "http_status": getattr(
                        getattr(exc, "response", None),
                        "status_code",
                        0,
                    ),
                    "committed": False,
                    "valid_votes": 0,
                    "approvals": 0,
                    "rejections": 0,
                    "unreachable_validators": 4,
                    "client_latency_ms": elapsed_ms,
                    "coordinator_latency_ms": 0.0,
                    "error": str(exc),
                }

            rows.append(row)

            print(
                f"{index + 1}/{args.requests}: "
                f"committed={row['committed']} "
                f"latency={elapsed_ms:.3f} ms"
            )

    wall_elapsed = time.perf_counter() - wall_start

    latencies = [
        row["client_latency_ms"]
        for row in rows
    ]

    committed_count = sum(
        bool(row["committed"])
        for row in rows
    )

    summary = {
        "experiment_id": experiment_id,
        "requests": len(rows),
        "committed": committed_count,
        "commit_rate": committed_count / len(rows),
        "wall_time_seconds": wall_elapsed,
        "throughput_requests_per_second": (
            len(rows) / wall_elapsed
        ),
        "mean_client_latency_ms": (
            statistics.mean(latencies)
        ),
        "median_client_latency_ms": (
            statistics.median(latencies)
        ),
        "p95_client_latency_ms": percentile(
            latencies,
            0.95,
        ),
        "minimum_client_latency_ms": min(latencies),
        "maximum_client_latency_ms": max(latencies),
    }

    raw_path = output_dir / (
        f"{experiment_id}-raw.csv"
    )

    summary_path = output_dir / (
        f"{experiment_id}-summary.json"
    )

    fieldnames = sorted(
        {
            key
            for row in rows
            for key in row.keys()
        }
    )

    with raw_path.open(
        "w",
        newline="",
        encoding="utf-8",
    ) as file:
        writer = csv.DictWriter(
            file,
            fieldnames=fieldnames,
        )
        writer.writeheader()
        writer.writerows(rows)

    with summary_path.open(
        "w",
        encoding="utf-8",
    ) as file:
        json.dump(summary, file, indent=2)

    print("\nSUMMARY")
    print(json.dumps(summary, indent=2))
    print("\nRAW RESULTS:", raw_path)
    print("SUMMARY FILE:", summary_path)


if __name__ == "__main__":
    main()
