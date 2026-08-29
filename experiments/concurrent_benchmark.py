import argparse
import asyncio
import csv
import json
import statistics
import time
import uuid
from pathlib import Path

import httpx


def percentile(values, probability):
    ordered = sorted(values)
    position = (len(ordered) - 1) * probability
    lower = int(position)
    upper = min(lower + 1, len(ordered) - 1)
    fraction = position - lower

    return (
        ordered[lower] * (1 - fraction)
        + ordered[upper] * fraction
    )


async def run_condition(
    client,
    url,
    base_request,
    request_count,
    concurrency,
):
    semaphore = asyncio.Semaphore(concurrency)
    experiment_id = (
        f"concurrency-{concurrency}-"
        f"{time.strftime('%Y%m%d-%H%M%S')}"
    )

    async def submit(index):
        request = dict(base_request)
        request["request_id"] = (
            f"{experiment_id}-{index:04d}-"
            f"{uuid.uuid4().hex[:8]}"
        )

        async with semaphore:
            start = time.perf_counter()

            try:
                response = await client.post(
                    url,
                    json=request,
                )

                elapsed_ms = (
                    time.perf_counter() - start
                ) * 1000

                response.raise_for_status()
                result = response.json()

                return {
                    "concurrency": concurrency,
                    "request_number": index,
                    "request_id": request["request_id"],
                    "committed": result["committed"],
                    "http_status": response.status_code,
                    "valid_votes": result["valid_votes"],
                    "approvals": result["approvals"],
                    "unreachable_validators": (
                        result["unreachable_validators"]
                    ),
                    "client_latency_ms": elapsed_ms,
                    "coordinator_latency_ms": (
                        result["total_latency_ms"]
                    ),
                }

            except Exception as exc:
                return {
                    "concurrency": concurrency,
                    "request_number": index,
                    "request_id": request["request_id"],
                    "committed": False,
                    "http_status": getattr(
                        getattr(exc, "response", None),
                        "status_code",
                        0,
                    ),
                    "valid_votes": 0,
                    "approvals": 0,
                    "unreachable_validators": 4,
                    "client_latency_ms": (
                        time.perf_counter() - start
                    )
                    * 1000,
                    "coordinator_latency_ms": 0.0,
                    "error": str(exc),
                }

    wall_start = time.perf_counter()

    rows = await asyncio.gather(
        *[
            submit(index)
            for index in range(request_count)
        ]
    )

    wall_seconds = time.perf_counter() - wall_start

    latencies = [
        row["client_latency_ms"]
        for row in rows
    ]

    committed = sum(
        bool(row["committed"])
        for row in rows
    )

    summary = {
        "concurrency": concurrency,
        "requests": request_count,
        "committed": committed,
        "commit_rate": committed / request_count,
        "wall_time_seconds": wall_seconds,
        "throughput_requests_per_second": (
            request_count / wall_seconds
        ),
        "mean_latency_ms": statistics.mean(
            latencies
        ),
        "median_latency_ms": statistics.median(
            latencies
        ),
        "p95_latency_ms": percentile(
            latencies,
            0.95,
        ),
        "minimum_latency_ms": min(latencies),
        "maximum_latency_ms": max(latencies),
    }

    return rows, summary


async def main():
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
        default=100,
    )

    parser.add_argument(
        "--levels",
        nargs="+",
        type=int,
        default=[1, 5, 10, 20],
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

    limits = httpx.Limits(
        max_connections=200,
        max_keepalive_connections=50,
    )

    all_rows = []
    summaries = []

    async with httpx.AsyncClient(
        timeout=30.0,
        limits=limits,
    ) as client:
        for concurrency in args.levels:
            print(
                f"Running concurrency={concurrency}"
            )

            rows, summary = await run_condition(
                client,
                args.url,
                base_request,
                args.requests,
                concurrency,
            )

            all_rows.extend(rows)
            summaries.append(summary)

            print(json.dumps(summary, indent=2))

    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    raw_path = (
        output_dir
        / "concurrent_benchmark_raw.csv"
    )

    summary_path = (
        output_dir
        / "concurrent_benchmark_summary.json"
    )

    with raw_path.open(
        "w",
        newline="",
        encoding="utf-8",
    ) as file:
        writer = csv.DictWriter(
            file,
            fieldnames=sorted(
                {
                    key
                    for row in all_rows
                    for key in row
                }
            ),
        )
        writer.writeheader()
        writer.writerows(all_rows)

    with summary_path.open(
        "w",
        encoding="utf-8",
    ) as file:
        json.dump(summaries, file, indent=2)

    print("\nFINAL SUMMARY")

    for summary in summaries:
        print(
            f"Concurrency {summary['concurrency']:>2}: "
            f"commit={summary['commit_rate']:.3f}, "
            f"throughput="
            f"{summary['throughput_requests_per_second']:.2f} req/s, "
            f"mean={summary['mean_latency_ms']:.2f} ms, "
            f"p95={summary['p95_latency_ms']:.2f} ms"
        )

    print("\nSAVED:", raw_path)
    print("SAVED:", summary_path)


if __name__ == "__main__":
    asyncio.run(main())
