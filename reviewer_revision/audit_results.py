"""Re-audit every public benchmark artifact and reconcile its raw observations."""

import argparse
import csv
import gzip
import json
from pathlib import Path
import time

from reviewer_revision.bootstrap import write_json
from reviewer_revision.checkpoints import verify_anchored_chain
from reviewer_revision.crypto import canonical, digest
from reviewer_revision.ledger import verify_chain, verify_block_credential
from reviewer_revision.requests import demo_request


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--benchmarks", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    meta = json.loads((args.benchmarks / "environment.json").read_text())
    trials = sorted((args.benchmarks / "trials").iterdir())
    assert len(trials) == meta["scenario_count"] * meta["repetitions"]
    requests_count = commits = pending = rejected = credential_bytes = block_bytes = checkpoints = 0
    identities = set()
    errors = []
    start = time.perf_counter()
    for directory in trials:
        summary = json.loads((directory / "summary.json").read_text())
        trust = json.loads((directory / "trust.json").read_text())
        policy = json.loads((directory / "policy.json").read_text())
        assert trust["ledger_id"] not in identities
        identities.add(trust["ledger_id"])
        with (directory / "requests.csv").open(newline="") as handle:
            raw = list(csv.DictReader(handle))
        assert len(raw) == summary["requests"] == meta["requests_per_trial"]
        assert len({row["request_id"] for row in raw}) == len(raw)
        requests_count += len(raw)
        statuses = {name: sum(row["status"] == name for row in raw) for name in ("approved", "pending", "rejected", "client_error")}
        commits += statuses["approved"]
        pending += statuses["pending"]
        rejected += statuses["rejected"]
        assert statuses["approved"] == summary["committed"]
        assert statuses["pending"] == summary["pending"]
        assert statuses["rejected"] == summary["rejected"]
        assert statuses["client_error"] == summary["client_errors"] == 0
        with gzip.open(directory / "public_artifacts.json.gz", "rt", encoding="utf-8") as handle:
            artifacts = json.load(handle)
        blocks, credentials, checkpoint = artifacts["blocks"], artifacts["credentials"], artifacts["checkpoint"]
        assert len(blocks) == len(credentials) == statuses["approved"]
        observed = {row["request_id"]: row for row in raw if row["status"] == "approved"}
        assert {block["request_id"] for block in blocks} == set(observed)
        if blocks:
            check = verify_anchored_chain(blocks, checkpoint, trust, require_latest=True)
            assert check["valid"], (directory, check)
            checkpoints += 1
        else:
            assert checkpoint is None and verify_chain(blocks, trust["ledger_id"])["valid"]
        for block, credential in zip(blocks, credentials):
            request = demo_request(policy, block["request_id"], trust["ledger_id"])
            check = verify_block_credential(block, credential, trust, policy, original_request=request, allow_issuer_only=policy["profile"] == "issuer-only")
            assert check["valid"] and check["evidence_content_checked"] and check["artifact_checked"], (directory, block["height"], check)
            assert int(observed[block["request_id"]]["credential_bytes"]) == len(canonical(credential))
            credential_bytes += len(canonical(credential))
            block_bytes += len(canonical(block))
    report = {"valid": True, "trials": len(trials), "requests": requests_count, "committed": commits, "pending": pending, "rejected": rejected, "unique_ledger_ids": len(identities), "credentials_independently_verified": commits, "credential_links_verified": commits, "anchored_blocks": commits, "signed_checkpoints_verified": checkpoints, "canonical_credential_bytes_total": credential_bytes, "canonical_block_bytes_total": block_bytes, "audit_wall_seconds": time.perf_counter() - start, "errors": errors, "scope": "Saved synthetic artifacts, each trial's preserved public trust and policy, and reconstructed deterministic submissions; no private keys."}
    write_json(args.output, report)
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
