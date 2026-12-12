"""Generate fresh experiment keys and public trust profiles out of band."""

import argparse
from copy import deepcopy
import json
from pathlib import Path
from uuid import uuid4

from reviewer_revision.crypto import did_for_key, ensure_key, load_key, public_b64, digest
from reviewer_revision.profiles import VALIDATORS, PROFILES, make_policy, validate_trust


def write_json(path: Path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")


def key_entry(key):
    return {"key_id": did_for_key(key), "public_key": public_b64(key)}


def init_runtime(root: Path) -> dict:
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    old_registry = root / "public" / "trust.json"
    if old_registry.exists():
        from reviewer_revision.profiles import read_trust
        existing = read_trust(old_registry)
        for identifier, entry in existing["validators"].items():
            if key_entry(load_key(root / "validators" / identifier / "private_key.pem"))["key_id"] != entry["key_id"]:
                raise ValueError("Existing validator key differs from pinned trust")
        for name in ("issuer", "witness"):
            if key_entry(load_key(root / name / "private_key.pem"))["key_id"] != existing[name]["key_id"]:
                raise ValueError("Existing issuer/witness key differs from pinned trust")
        for profile in PROFILES:
            path = root / "public" / f"{profile}.json"
            if not path.exists():
                write_json(path, make_policy(profile))
            else:
                from reviewer_revision.profiles import read_policy
                if digest(read_policy(path)) != digest(make_policy(profile)):
                    raise ValueError("Existing public policy differs from the pinned profile")
        return existing
    registry = {
        "schema": "governance-trust-v2", "ledger_id": f"urn:uuid:{uuid4()}", "validators": {},
        "issuer": key_entry(ensure_key(root / "issuer" / "private_key.pem")),
        "witness": key_entry(ensure_key(root / "witness" / "private_key.pem")),
        "revoked_key_ids": [], "revoked_credential_ids": [],
    }
    for identifier, role in VALIDATORS.items():
        key = ensure_key(root / "validators" / identifier / "private_key.pem")
        registry["validators"][identifier] = {**role, **key_entry(key)}
    validate_trust(registry)
    write_json(old_registry, registry)
    for profile in PROFILES:
        write_json(root / "public" / f"{profile}.json", make_policy(profile))
    return registry


def isolated_run(root: Path, base_trust: dict, profile: str) -> tuple[dict, dict]:
    """Reuse validator identities, but create fresh issuer/witness keys and ledger ID."""
    if (root / "public" / "trust.json").exists():
        raise ValueError("Run storage already initialized; use a fresh directory")
    trust = deepcopy(base_trust)
    trust["ledger_id"] = f"urn:uuid:{uuid4()}"
    for name in ("issuer", "witness"):
        trust[name] = key_entry(ensure_key(root / name / "private_key.pem"))
    policy = make_policy(profile)
    validate_trust(trust)
    write_json(root / "public" / "trust.json", trust)
    write_json(root / "public" / "policy.json", policy)
    return trust, policy


def main():
    parser = argparse.ArgumentParser(description="Provision a fresh reviewer-revision demonstration")
    parser.add_argument("--root", type=Path, required=True)
    args = parser.parse_args()
    trust = init_runtime(args.root.resolve())
    print(json.dumps({"ledger_id": trust["ledger_id"], "trust_sha256": digest(trust), "policy_profiles": list(PROFILES)}, indent=2))


if __name__ == "__main__":
    main()
