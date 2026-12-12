"""Repeatable matched-baseline, failure, concurrent-network and verifier benchmarks.

Run as ``python -m reviewer_revision.benchmark --output <new-directory>``.
All service keys, databases and stdout logs live in a temporary directory.
The output contains only synthetic public evidence and measured results.
"""

import argparse
import asyncio
from collections import Counter, defaultdict
import csv
from dataclasses import asdict, dataclass
import gzip
import importlib.metadata
import json
import os
from pathlib import Path
import platform
import random
import statistics
import sys
from tempfile import TemporaryDirectory
import time

import httpx

from reviewer_revision.bootstrap import write_json
from reviewer_revision.checkpoints import verify_anchored_chain
from reviewer_revision.credentials import verify_credential
from reviewer_revision.crypto import canonical
from reviewer_revision.harness import Deployment, PROJECT
from reviewer_revision.ledger import verify_block_credential
from reviewer_revision.profiles import VALIDATORS
from reviewer_revision.requests import demo_request


T95 = [None, 12.706, 4.303, 3.182, 2.776445105, 2.571, 2.447, 2.365, 2.306, 2.262, 2.228, 2.201, 2.179, 2.160, 2.145, 2.131, 2.120, 2.110, 2.101, 2.093, 2.086, 2.080, 2.074, 2.069, 2.064, 2.060, 2.056, 2.052, 2.048, 2.045]


@dataclass(frozen=True)
class Scenario:
    name: str
    family: str
    profile: str
    concurrency: int
    proxy: bool = False
    latency_ms: int = 0
    jitter_ms: int = 0
    blocked: tuple = ()
    stopped: tuple = ()
    drop_ppm: int = 0
    expected: str = "approved"


def scenarios():
    result = []
    for p in ("issuer-only", "equal-quorum", "mandatory-quorum"):
        for c in (1, 10, 20):
            result.append(Scenario(f"direct-{p}-c{c}", "matched-baseline", p, c))
    for c in (1, 5, 10, 20):
        for label, delay, jitter in (("proxy-local", 0, 0), ("national", 60, 10), ("international", 220, 30)):
            result.append(Scenario(f"{label}-c{c}", "network", "mandatory-quorum", c, True, delay, jitter))
    for name, stopped, expected in (("one-down", ("federal",), "approved"), ("two-down", ("federal", "state"), "pending")):
        result.append(Scenario(f"equal-{name}-c1", "availability", "equal-quorum", 1, stopped=stopped, expected=expected))
    for name, blocked, drop, expected in (("optional-down", ("industry",), 0, "approved"), ("mandatory-down", ("federal",), 0, "pending"), ("two-down", ("industry", "responsible-ai"), 0, "pending"), ("loss-20pct", (), 200000, "variable")):
        result.append(Scenario(f"international-{name}-c10", "network-fault", "mandatory-quorum", 10, True, 220, 30, blocked=blocked, drop_ppm=drop, expected=expected))
    return result


def percentile(values, probability=.95):
    sorted_values = sorted(values)
    pos = (len(sorted_values) - 1) * probability
    left = int(pos)
    return sorted_values[left] + (pos - left) * (sorted_values[min(left + 1, len(sorted_values) - 1)] - sorted_values[left])


def stat(values):
    n = len(values)
    mean = statistics.mean(values)
    if n == 1:
        return {"mean": mean, "sd": None, "ci95_lower": None, "ci95_upper": None}
    sd = statistics.stdev(values)
    half_width = T95[n - 1] * sd / n**.5
    return {"mean": mean, "sd": sd, "ci95_lower": mean - half_width, "ci95_upper": mean + half_width}


def to_csv(path: Path, records: list):
    if not records:
        return
    keys = list(dict.fromkeys(key for record in records for key in record))
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=keys, lineterminator="\n")
        writer.writeheader()
        writer.writerows(records)


def environment():
    packages = {name: importlib.metadata.version(name) for name in ("fastapi", "uvicorn", "httpx", "pydantic", "cryptography", "starlette")}
    memory = None
    cpu_model = platform.processor()
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("model name"):
                cpu_model = line.split(":", 1)[1].strip()
                break
        for line in Path("/proc/meminfo").read_text().splitlines():
            if line.startswith("MemTotal:"):
                memory = int(line.split()[1]) * 1024
                break
    except OSError:
        pass
    return {"platform": platform.platform(), "machine": platform.machine(), "cpu_model": cpu_model, "os_reported_logical_cpus": os.cpu_count(), "os_reported_memory_bytes": memory, "python": platform.python_version(), "packages": packages, "runtime": "separate loopback HTTP processes, no Docker", "validator_workers_per_process": 1, "coordinator_workers": 1, "witness_workers": 1, "network_proxy": "application-layer HTTP downstream response delay and independent seeded replacement of reviewer responses with HTTP 503; no packet-level emulation", "coordinator_http_timeout_seconds_per_operation": 2, "client_timeout_seconds": 30, "max_connections": 128, "storage": "local SQLite WAL, coordinator and witness synchronous=FULL", "checkpoint_timing": "after each measured trial; excluded from submission latency and throughput", "warmup": "none; initial client connection included; services healthy before timing"}


async def drive_requests(run, scenario: Scenario, repetition: int, requests: int):
    payloads = [demo_request(run.policy, f"{scenario.name}-r{repetition}-{i:04d}", run.trust["ledger_id"]) for i in range(requests)]
    serialized = [canonical(payload) for payload in payloads]
    rows = [None] * requests
    iterator = iter(range(requests))
    async with httpx.AsyncClient(timeout=30, trust_env=False, limits=httpx.Limits(max_connections=128, max_keepalive_connections=64)) as client:
        async def worker():
            for i in iterator:
                start = time.perf_counter()
                try:
                    response = await client.post(run.url + "/governance/submit", content=serialized[i], headers={"Content-Type": "application/json"})
                    latency = (time.perf_counter() - start) * 1000
                    result = response.json()
                    if response.status_code != 200:
                        raise RuntimeError(f"HTTP {response.status_code}: {result}")
                    assessment = result["assessment"]
                    rows[i] = {"scenario": scenario.name, "repetition": repetition, "concurrency": scenario.concurrency, "request_index": i, "request_id": payloads[i]["request_id"], "status": result["status"], "committed": result["committed"], "approvals": len(assessment["approvals"]), "rejections": len(assessment["rejections"]), "missing": len(assessment["missing"]), "reason": assessment["reason"], "response_status": response.status_code, "latency_ms": latency, "request_bytes": len(serialized[i]), "credential_bytes": len(canonical(result["credential"])) if result["credential"] else 0}
                    rows[i]["missing_validator_ids"] = ";".join(assessment["missing"])
                    rows[i]["validator_results"] = json.dumps(result["validator_results"], separators=(",", ":"), sort_keys=True)
                except (httpx.HTTPError, ValueError, KeyError, RuntimeError) as exc:
                    rows[i] = {"scenario": scenario.name, "repetition": repetition, "concurrency": scenario.concurrency, "request_index": i, "request_id": payloads[i]["request_id"], "status": "client_error", "committed": False, "approvals": None, "rejections": None, "missing": None, "reason": str(exc), "response_status": None, "latency_ms": (time.perf_counter() - start) * 1000, "request_bytes": len(serialized[i]), "credential_bytes": 0}
        started = time.perf_counter()
        await asyncio.gather(*(worker() for _ in range(min(scenario.concurrency, requests))))
        wall = time.perf_counter() - started
    return rows, wall, payloads


def set_processes(deployment, stopped):
    for identifier, server in deployment.validators.items():
        if identifier in stopped:
            server.stop()
        else:
            server.start()


def run_trial(deployment, scenario, repetition, count, seed, output, keep_artifacts):
    set_processes(deployment, scenario.stopped)
    deployment.set_faults(scenario.latency_ms, scenario.jitter_ms, blocked=scenario.blocked, drop_ppm=scenario.drop_ppm, seed=seed + repetition)
    label = f"{scenario.name}-r{repetition}"
    with deployment.new_run(label, scenario.profile, via_proxy=scenario.proxy, timeout=2, witness=True) as run, httpx.Client(timeout=30, trust_env=False) as client:
        rows, wall, payloads = asyncio.run(drive_requests(run, scenario, repetition, count))
        artifact = run.export(client)
        status_counts = Counter(row["status"] for row in rows)
        committed = sum(row["committed"] for row in rows)
        actual_blocks = artifact["blocks"]
        actual_credentials = artifact["credentials"]
        by_request = {request["request_id"]: request for request in payloads}
        linked_ids = {block["request_id"] for block in actual_blocks}
        committed_ids = {row["request_id"] for row in rows if row["committed"]}
        errors = []
        if linked_ids != committed_ids or not len(actual_blocks) == len(actual_credentials) == committed:
            errors.append("Ledger/credential counts or request identifiers disagree")
        verification_start = time.perf_counter()
        for block, credential in zip(actual_blocks, actual_credentials):
            check = verify_block_credential(block, credential, run.trust, run.policy, original_request=by_request.get(block["request_id"]), allow_issuer_only=scenario.profile == "issuer-only")
            if not check["valid"] or not check["evidence_content_checked"]:
                errors.append(f"Block {block['height']}: {check['errors']}")
        audit_ms = (time.perf_counter() - verification_start) * 1000
        checkpoint, checkpoint_ms = None, None
        if committed:
            start = time.perf_counter()
            checkpoint = run.anchor(client, artifact)
            checkpoint_ms = (time.perf_counter() - start) * 1000
            audited = verify_anchored_chain(actual_blocks, checkpoint, run.trust, require_latest=True)
            if not audited["valid"]:
                errors.append(f"Witness audit failure: {audited['errors']}")
        health = client.get(run.url + "/health").json()
        if health["requests"] != count or health["blocks"] != committed:
            errors.append("Persisted request or block counts disagree")
        if status_counts["client_error"]:
            errors.append(f"{status_counts['client_error']} unexpected HTTP/client failures")
        deviations = []
        if scenario.expected != "variable" and status_counts[scenario.expected] != count:
            deviations.append(f"Scenario expected all {scenario.expected}, observed {dict(status_counts)}")
        # Unexpected unavailability is a measured result, not a cryptographic
        # audit failure. Do not discard a trial that failed to meet availability
        # expectations. Unexpected approvals in a no-approval case ARE failures.
        if scenario.expected in ("pending", "rejected") and committed:
            errors.append("Unexpected approval in a scenario expected to block commitment")
        latencies = [row["latency_ms"] for row in rows]
        sizes = [row["credential_bytes"] for row in rows if row["committed"]]
        summary = {**asdict(scenario), "repetition": repetition, "requests": count, "committed": committed, "pending": status_counts["pending"], "rejected": status_counts["rejected"], "client_errors": status_counts["client_error"], "commit_rate": committed / count, "wall_seconds": wall, "attempted_requests_per_second": count / wall, "committed_requests_per_second": committed / wall, "mean_latency_ms": statistics.mean(latencies), "median_latency_ms": statistics.median(latencies), "p95_latency_ms": percentile(latencies), "min_latency_ms": min(latencies), "max_latency_ms": max(latencies), "mean_request_bytes": statistics.mean(row["request_bytes"] for row in rows), "mean_credential_bytes": statistics.mean(sizes) if sizes else 0, "credential_and_evidence_audit_ms": audit_ms, "checkpoint_ms": checkpoint_ms, "all_artifacts_valid": not errors, "errors": errors, "expected_outcome_deviations": deviations, "anchored_blocks": committed if checkpoint else 0}
        trial_dir = output / "trials" / label
        trial_dir.mkdir(parents=True, exist_ok=False)
        to_csv(trial_dir / "requests.csv", rows)
        write_json(trial_dir / "summary.json", summary)
        write_json(trial_dir / "trust.json", run.trust)
        write_json(trial_dir / "policy.json", run.policy)
        if keep_artifacts:
            with gzip.open(trial_dir / "public_artifacts.json.gz", "wt", encoding="utf-8") as handle:
                json.dump({"blocks": actual_blocks, "credentials": actual_credentials, "checkpoint": checkpoint}, handle, separators=(",", ":"), ensure_ascii=False)
        samples = {"trust": run.trust, "policy": run.policy, "credentials": actual_credentials}
        if committed and not errors and scenario.family == "matched-baseline" and scenario.concurrency == 1:
            sample_path = output / "examples" / scenario.profile
            if not sample_path.exists():
                write_json(sample_path / "credential.json", actual_credentials[0])
                write_json(sample_path / "request.json", by_request[actual_blocks[0]["request_id"]])
                write_json(sample_path / "trust.json", run.trust)
                write_json(sample_path / "policy.json", run.policy)
                write_json(sample_path / "ledger.json", {"blocks": actual_blocks})
                write_json(sample_path / "checkpoint.json", checkpoint)
        if errors:
            raise AssertionError(f"{label}: {errors}")
        return summary, rows, samples


def aggregate(trials):
    groups = defaultdict(list)
    for trial in trials:
        groups[trial["name"]].append(trial)
    output = []
    metric_names = ("attempted_requests_per_second", "committed_requests_per_second", "mean_latency_ms", "median_latency_ms", "p95_latency_ms", "mean_request_bytes", "mean_credential_bytes", "commit_rate")
    for label, runs in groups.items():
        sample = runs[0]
        result = {key: sample[key] for key in asdict(scenarios()[0])}
        result.update({"repetitions": len(runs), "requests_per_repetition": sample["requests"], "total_requests": sum(r["requests"] for r in runs), "total_committed": sum(r["committed"] for r in runs), "total_pending": sum(r["pending"] for r in runs), "total_rejected": sum(r["rejected"] for r in runs), "all_artifacts_valid": all(r["all_artifacts_valid"] for r in runs), "total_anchored_blocks": sum(r["anchored_blocks"] for r in runs)})
        result["trials_with_expected_outcome_deviation"] = sum(bool(r.get("expected_outcome_deviations")) for r in runs)
        for metric in metric_names:
            for name, value in stat([r[metric] for r in runs]).items():
                result[f"{metric}_{name}"] = value
        output.append(result)
    return sorted(output, key=lambda item: (item["family"], item["name"]))


def verifier_benchmark(samples, repetitions, output):
    records, raw = [], []
    for profile, sample in sorted(samples.items()):
        credentials = sample["credentials"]
        if not credentials:
            continue
        options = {"allow_issuer_only": profile == "issuer-only"}
        for repetition in range(1, repetitions + 1):
            latencies = []
            start = time.perf_counter()
            for index, credential in enumerate(credentials):
                timer = time.perf_counter()
                result = verify_credential(credential, sample["trust"], sample["policy"], **options)
                latency = (time.perf_counter() - timer) * 1000
                if not result["valid"]:
                    raise AssertionError(f"Offline verification failure: {result}")
                latencies.append(latency)
                raw.append({"profile": profile, "repetition": repetition, "index": index, "latency_ms": latency, "approval_count": result["approval_count"], "valid": result["valid"]})
            wall = time.perf_counter() - start
            records.append({"profile": profile, "repetition": repetition, "verifications": len(credentials), "valid": len(credentials), "throughput_per_second": len(credentials) / wall, "mean_latency_ms": statistics.mean(latencies), "p95_latency_ms": percentile(latencies)})
    summaries = []
    for profile in sorted(samples):
        runs = [row for row in records if row["profile"] == profile]
        if runs:
            summary = {"profile": profile, "repetitions": len(runs), "total_verifications": sum(run["verifications"] for run in runs), "total_valid": sum(run["valid"] for run in runs)}
            for metric in ("throughput_per_second", "mean_latency_ms", "p95_latency_ms"):
                summary.update({metric + "_" + key: value for key, value in stat([run[metric] for run in runs]).items()})
            summaries.append(summary)
    to_csv(output / "verification_raw.csv", raw)
    to_csv(output / "verification_runs.csv", records)
    to_csv(output / "verification_aggregate.csv", summaries)
    write_json(output / "verification_aggregate.json", summaries)


def read_finished_trial(output, scenario, repetition):
    """Resume without altering already collected request observations."""
    directory = output / "trials" / f"{scenario.name}-r{repetition}"
    summary = json.loads((directory / "summary.json").read_text())
    with (directory / "requests.csv").open(newline="") as handle:
        rows = list(csv.DictReader(handle))
    for row in rows:
        row["committed"] = row["committed"] == "True"
        for field in ("repetition", "concurrency", "request_index", "approvals", "rejections", "missing", "response_status", "request_bytes", "credential_bytes"):
            row[field] = int(row[field]) if row[field] else None
        row["latency_ms"] = float(row["latency_ms"])
    if len(rows) != summary["requests"] or sum(row["committed"] for row in rows) != summary["committed"]:
        raise ValueError("Existing trial raw observations are incomplete")
    trust = json.loads((directory / "trust.json").read_text())
    policy = json.loads((directory / "policy.json").read_text())
    # The first campaign used a stop-on-deviation convention. Reclassify an
    # availability deviation only after checking actual public artifacts again.
    if not summary["all_artifacts_valid"] and summary["errors"] and all(error.startswith("Scenario expected all approved, observed") for error in summary["errors"]):
        with gzip.open(directory / "public_artifacts.json.gz", "rt", encoding="utf-8") as handle:
            saved = json.load(handle)
        blocks, credentials, checkpoint = saved["blocks"], saved["credentials"], saved["checkpoint"]
        assert len(blocks) == len(credentials) == summary["committed"]
        assert verify_anchored_chain(blocks, checkpoint, trust, require_latest=True)["valid"]
        assert {block["request_id"] for block in blocks} == {row["request_id"] for row in rows if row["committed"]}
        for block, credential in zip(blocks, credentials):
            request = demo_request(policy, block["request_id"], trust["ledger_id"])
            assert verify_block_credential(block, credential, trust, policy, original_request=request, allow_issuer_only=policy["profile"] == "issuer-only")["valid"]
        write_json(directory / "summary_original_stop_on_deviation.json", summary)
        summary = {**summary, "all_artifacts_valid": True, "errors": [], "expected_outcome_deviations": summary["errors"], "deviation_reassessment": "Retained all raw outcomes; all committed credential links and witness checkpoint independently re-verified."}
        write_json(directory / "summary.json", summary)
    if not summary["all_artifacts_valid"]:
        raise ValueError("Cannot resume past an unresolved artifact verification error")
    sample = {"trust": trust, "policy": policy, "credentials": []}
    if scenario.family == "matched-baseline" and scenario.concurrency == 1 and repetition == 1:
        with gzip.open(directory / "public_artifacts.json.gz", "rt", encoding="utf-8") as handle:
            sample["credentials"] = json.load(handle)["credentials"]
    return summary, rows, sample


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--requests", type=int, default=100)
    parser.add_argument("--repetitions", type=int, default=5)
    parser.add_argument("--seed", type=int, default=20261211)
    parser.add_argument("--families", nargs="+", default=["matched-baseline", "network", "availability", "network-fault"], choices=["matched-baseline", "network", "availability", "network-fault"])
    parser.add_argument("--no-artifacts", action="store_true")
    parser.add_argument("--resume", action="store_true", help="Retain completed trials and finish missing trials from the same configured campaign")
    args = parser.parse_args()
    if not 1 <= args.repetitions <= 30 or not 1 <= args.requests <= 1000:
        parser.error("Use 1-30 repetitions and 1-1000 requests per run")
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=args.resume)
    configs = [scenario for scenario in scenarios() if scenario.family in args.families]
    env_path = output / "environment.json"
    metadata = {**environment(), "seed": args.seed, "requests_per_trial": args.requests, "repetitions": args.repetitions, "scenario_count": len(configs), "scenarios": [asdict(config) for config in configs], "statistics": "Per-run metrics aggregated with sample SD and two-sided Student t 95% CI for the mean. P95 is linearly interpolated within each trial; aggregates average run P95 values."}
    if args.resume:
        saved = json.loads(env_path.read_text())
        for field in ("seed", "requests_per_trial", "repetitions", "scenario_count", "scenarios", "platform", "packages"):
            if json.dumps(saved[field], sort_keys=True) != json.dumps(metadata[field], sort_keys=True):
                raise ValueError(f"Existing campaign configuration differs: {field}")
        saved["resume_note"] = "Campaign stopped after a valid 99/100 national c20 trial triggered the original expectation assertion. All finished request data retained; its artifacts re-audited and missing trials completed with fresh test-service keys. Each run's public keys and policy are preserved. Older raw rows lack per-validator failure details."
        write_json(env_path, saved)
    else:
        write_json(env_path, metadata)
    trials, raw, samples = [], [], {}
    rng = random.Random(args.seed)
    with TemporaryDirectory(prefix="governance-review-bench-") as runtime, Deployment(Path(runtime)) as deployment:
        for repetition in range(1, args.repetitions + 1):
            ordered = list(configs)
            rng.shuffle(ordered)
            for scenario in ordered:
                trial_dir = output / "trials" / f"{scenario.name}-r{repetition}"
                if args.resume and trial_dir.is_dir():
                    summary, rows, sample = read_finished_trial(output, scenario, repetition)
                else:
                    summary, rows, sample = run_trial(deployment, scenario, repetition, args.requests, args.seed, output, not args.no_artifacts)
                trials.append(summary)
                raw.extend(rows)
                if scenario.family == "matched-baseline" and scenario.concurrency == 1 and scenario.profile not in samples and sample["credentials"]:
                    samples[scenario.profile] = sample
                write_json(output / "partial_aggregate.json", aggregate(trials))
                print(f"{len(trials)}/{len(configs) * args.repetitions} {scenario.name} r{repetition}: committed={summary['committed']}/{args.requests}, rate={summary['attempted_requests_per_second']:.2f} req/s, mean={summary['mean_latency_ms']:.2f} ms", flush=True)
        set_processes(deployment, ())
    summaries = aggregate(trials)
    to_csv(output / "benchmark_runs.csv", trials)
    to_csv(output / "benchmark_raw.csv", raw)
    to_csv(output / "benchmark_aggregate.csv", summaries)
    write_json(output / "benchmark_aggregate.json", summaries)
    verifier_benchmark(samples, args.repetitions, output)
    print(json.dumps({"trials": len(trials), "requests": len(raw), "committed": sum(row["committed"] for row in raw), "all_artifacts_valid": all(row["all_artifacts_valid"] for row in trials), "output": str(output)}, indent=2))


if __name__ == "__main__":
    main()
