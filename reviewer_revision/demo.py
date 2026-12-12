"""Submit a synthetic request to the isolated Compose deployment and anchor it."""

import argparse
import json
from pathlib import Path
from uuid import uuid4

import httpx

from reviewer_revision.bootstrap import write_json
from reviewer_revision.checkpoints import verify_membership
from reviewer_revision.profiles import read_policy, read_trust
from reviewer_revision.requests import demo_request


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--public", type=Path, default=Path(".review-runtime/public"))
    parser.add_argument("--coordinator", default="http://127.0.0.1:8180")
    parser.add_argument("--witness", default="http://127.0.0.1:8181")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    trust = read_trust(args.public / "trust.json")
    policy = read_policy(args.public / "mandatory-quorum.json")
    args.output.mkdir(parents=True, exist_ok=False)
    request = demo_request(policy, f"compose-demo-{uuid4()}", trust["ledger_id"])
    with httpx.Client(timeout=30, trust_env=False) as client:
        response = client.post(args.coordinator + "/governance/submit", json=request)
        response.raise_for_status()
        result = response.json()
        write_json(args.output / "submission.json", result)
        if not result["committed"]:
            print(json.dumps({"committed": False, "assessment": result["assessment"]}, indent=2))
            raise SystemExit(1)
        response = client.get(args.coordinator + "/ledger")
        response.raise_for_status()
        export = response.json()
        response = client.post(args.witness + "/checkpoints", json={"blocks": export["blocks"], "credentials": export["credentials"]})
        response.raise_for_status()
        checkpoint = response.json()
    check = verify_membership(result["credential"], export["blocks"], checkpoint, trust, policy, original_request=request)
    for name, value in (("request", request), ("credential", result["credential"]), ("ledger", export), ("checkpoint", checkpoint), ("trust", trust), ("policy", policy), ("verification", check)):
        write_json(args.output / f"{name}.json", value)
    print(json.dumps(check, indent=2))
    if not check["valid"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
