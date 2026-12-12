"""Relying-party CLI. Only public trust/policy, evidence and optional artifacts."""

import argparse
import json
from pathlib import Path

from reviewer_revision.checkpoints import verify_membership, verify_anchored_chain
from reviewer_revision.credentials import verify_credential
from reviewer_revision.crypto import strict_json
from reviewer_revision.profiles import read_policy, read_trust


def main():
    parser = argparse.ArgumentParser(description="Verify revised governance credentials or a witness-anchored audit log")
    parser.add_argument("--trust", type=Path, required=True, help="Public trust snapshot obtained independently of the issuer")
    parser.add_argument("--policy", type=Path, required=True, help="Externally configured approval profile")
    parser.add_argument("--credential", type=Path)
    parser.add_argument("--request", type=Path, help="Optional independently retained submission including model and evidence bytes")
    parser.add_argument("--artifact", type=Path, help="Optional local model artifact file to hash; never loaded as an executable model")
    parser.add_argument("--record-hash")
    parser.add_argument("--request-id")
    parser.add_argument("--ledger", type=Path, help="JSON export with a blocks array, or JSONL blocks")
    parser.add_argument("--checkpoint", type=Path, help="Latest signed checkpoint obtained from the independently trusted witness")
    parser.add_argument("--allow-issuer-only", action="store_true", help="Explicitly accept the non-multisigner experimental baseline")
    args = parser.parse_args()
    if bool(args.ledger) != bool(args.checkpoint) or not (args.credential or args.ledger):
        parser.error("Supply a credential, or both ledger and checkpoint; they can also be combined")
    trust, policy = read_trust(args.trust), read_policy(args.policy)
    verification_options = {
        "expected_record_hash": args.record_hash, "expected_request_id": args.request_id,
        "expected_artifact": args.artifact.read_bytes() if args.artifact else None,
        "original_request": strict_json(args.request.read_bytes()) if args.request else None,
        "allow_issuer_only": args.allow_issuer_only,
    }
    result = None
    if args.ledger:
        if args.ledger.suffix == ".jsonl":
            blocks = [strict_json(line) for line in args.ledger.read_bytes().splitlines() if line.strip()]
        else:
            value = strict_json(args.ledger.read_bytes())
            blocks = value["blocks"] if isinstance(value, dict) else value
        checkpoint = strict_json(args.checkpoint.read_bytes())
        if args.credential:
            result = verify_membership(strict_json(args.credential.read_bytes()), blocks, checkpoint, trust, policy, **verification_options)
        else:
            result = verify_anchored_chain(blocks, checkpoint, trust, require_latest=True)
    else:
        result = verify_credential(strict_json(args.credential.read_bytes()), trust, policy, **verification_options)
    print(json.dumps(result, indent=2))
    if not result["valid"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
