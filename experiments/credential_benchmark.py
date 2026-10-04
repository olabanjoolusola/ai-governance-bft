import argparse
import json
import statistics
import time
from pathlib import Path

import httpx


def main():
    parser = argparse.ArgumentParser(
        description="Measure W3C credential issuance overhead"
    )
    parser.add_argument(
        "--url",
        default="http://localhost:8080/governance/submit",
    )
    parser.add_argument("--request", required=True)
    parser.add_argument("--requests", type=int, default=20)
    parser.add_argument(
        "--output",
        default="results/credential_benchmark_summary.json",
    )
    arguments = parser.parse_args()

    template = json.loads(
        Path(arguments.request).read_text(encoding="utf-8")
    )
    latencies = []
    credential_sizes = []
    committed = 0

    with httpx.Client(timeout=30.0) as client:
        for index in range(arguments.requests):
            payload = dict(template)
            payload["request_id"] = (
                f"vc-benchmark-{time.time_ns()}-{index}"
            )
            started = time.perf_counter()
            response = client.post(arguments.url, json=payload)
            response.raise_for_status()
            result = response.json()
            latencies.append((time.perf_counter() - started) * 1000)
            if result["committed"]:
                committed += 1
                encoded = json.dumps(
                    result["verifiable_credential"],
                    sort_keys=True,
                    separators=(",", ":"),
                ).encode("utf-8")
                credential_sizes.append(len(encoded))

    summary = {
        "requests": arguments.requests,
        "committed": committed,
        "commit_rate": committed / arguments.requests,
        "mean_end_to_end_latency_ms": statistics.mean(latencies),
        "median_end_to_end_latency_ms": statistics.median(latencies),
        "mean_credential_size_bytes": (
            statistics.mean(credential_sizes)
            if credential_sizes
            else None
        ),
    }
    output = Path(arguments.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
