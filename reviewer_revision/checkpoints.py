"""Independently retained, signed ledger-head checkpoints.

Only the witness private key can sign a new witness checkpoint. A client
must obtain the latest checkpoint through an independently trusted channel.
The witness checks ledger structure, credential links, endorsement signatures,
and extension of its retained head. It cannot establish the truth of claims
inside evidence or prevent an unwitnessed suffix from being rewritten.
"""

import sqlite3
from contextlib import closing
from pathlib import Path

from reviewer_revision.credentials import utc_now, valid_timestamp
from reviewer_revision.crypto import canonical, digest, did_for_key, sign, strict_json, verify
from reviewer_revision.ledger import verify_chain, verify_block_credential
from reviewer_revision.profiles import validate_trust, validate_policy


def verify_checkpoint_signature(checkpoint: dict, trust: dict):
    if not isinstance(checkpoint, dict) or set(checkpoint) != {"schema", "ledger_id", "height", "block_hash", "witness_key_id", "issued_at", "signature"}:
        raise ValueError("Malformed witness checkpoint")
    entry = trust["witness"]
    if checkpoint["schema"] != "governance-witness-checkpoint-v1" or checkpoint["ledger_id"] != trust["ledger_id"] or checkpoint["witness_key_id"] != entry["key_id"]:
        raise ValueError("Checkpoint identity mismatch")
    if entry["key_id"] in trust["revoked_key_ids"]:
        raise ValueError("Witness key is revoked in the relying-party snapshot")
    height, block_hash = checkpoint["height"], checkpoint["block_hash"]
    if type(height) is not int or height < 0 or not isinstance(block_hash, str) or len(block_hash) != 64 or any(char not in "0123456789abcdef" for char in block_hash):
        raise ValueError("Malformed checkpoint head")
    valid_timestamp(checkpoint["issued_at"])
    unsigned = {name: value for name, value in checkpoint.items() if name != "signature"}
    if not verify(entry["public_key"], unsigned, checkpoint["signature"]):
        raise ValueError("Invalid witness signature")


def verify_anchored_chain(blocks: list, checkpoint: dict, trust: dict, *, require_latest=False) -> dict:
    result = verify_chain(blocks, trust["ledger_id"])
    result["checkpoint_valid"] = False
    if not result["valid"]:
        return result
    try:
        validate_trust(trust)
        verify_checkpoint_signature(checkpoint, trust)
        height = checkpoint["height"]
        if height >= len(blocks) or blocks[height]["block_hash"] != checkpoint["block_hash"]:
            raise ValueError("Ledger differs from or omits the independently retained checkpoint")
        result["checkpoint_valid"] = True
        result["anchored_block_count"] = height + 1
        result["unanchored_block_count"] = len(blocks) - height - 1
        if require_latest and result["unanchored_block_count"]:
            raise ValueError("Ledger contains an unanchored suffix")
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        result["valid"] = False
        result["errors"].append(str(exc))
    return result


def verify_membership(credential: dict, blocks: list, checkpoint: dict, trust: dict, policy: dict, **options) -> dict:
    """Check inclusion in a prefix anchored by an independent witness."""
    chain = verify_anchored_chain(blocks, checkpoint, trust)
    if not chain["valid"]:
        return {"valid": False, "errors": chain["errors"], "checkpoint_valid": False}
    try:
        height = credential["credentialSubject"]["ledgerReference"]["height"]
        if type(height) is not int or height < 0 or height > checkpoint["height"]:
            raise ValueError("Credential is outside the anchored ledger prefix")
        result = verify_block_credential(blocks[height], credential, trust, policy, **options)
        result["checkpoint_valid"] = chain["checkpoint_valid"]
        result["anchored_membership_valid"] = result["valid"]
        return result
    except (ValueError, KeyError, TypeError, IndexError) as exc:
        return {"valid": False, "errors": [str(exc)], "checkpoint_valid": True, "anchored_membership_valid": False}


class WitnessStore:
    """One persistent witness with a distinct key and no coordinator write access."""

    def __init__(self, path: Path, key, trust: dict, policy: dict):
        self.path = path
        self.key = key
        self.trust = validate_trust(trust)
        self.policy = validate_policy(policy)
        if did_for_key(key) != trust["witness"]["key_id"]:
            raise ValueError("Witness key does not match independent trust registry")
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        with closing(self.connect()) as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("CREATE TABLE IF NOT EXISTS config (name TEXT PRIMARY KEY, value TEXT NOT NULL)")
            db.execute("CREATE TABLE IF NOT EXISTS checkpoints (height INTEGER PRIMARY KEY, ledger_id TEXT NOT NULL, head TEXT NOT NULL, payload BLOB NOT NULL)")
            config = {"ledger_id": trust["ledger_id"], "policy_hash": digest(policy), "witness_key_id": trust["witness"]["key_id"], "issuer_key_id": trust["issuer"]["key_id"], "validator_key_ids": digest({name: entry["key_id"] for name, entry in trust["validators"].items()})}
            db.execute("BEGIN IMMEDIATE")
            for name, value in config.items():
                row = db.execute("SELECT value FROM config WHERE name=?", (name,)).fetchone()
                if row and row[0] != value:
                    raise ValueError("Witness database belongs to another ledger, key set, or policy")
                db.execute("INSERT OR IGNORE INTO config VALUES (?, ?)", (name, value))
            existing = db.execute("SELECT ledger_id, payload FROM checkpoints ORDER BY height DESC LIMIT 1").fetchone()
            if existing:
                if existing[0] != trust["ledger_id"]:
                    raise ValueError("Witness storage belongs to another ledger")
                verify_checkpoint_signature(strict_json(existing[1]), trust)
            db.commit()

    def connect(self):
        db = sqlite3.connect(self.path, isolation_level=None, timeout=15)
        db.execute("PRAGMA synchronous=FULL")
        return db

    def latest(self):
        with closing(self.connect()) as db:
            row = db.execute("SELECT payload FROM checkpoints ORDER BY height DESC LIMIT 1").fetchone()
            return strict_json(row[0]) if row else None

    def anchor(self, blocks: list, credentials: list):
        chain = verify_chain(blocks, self.trust["ledger_id"])
        if not chain["valid"] or not blocks or not isinstance(credentials, list) or len(credentials) != len(blocks):
            raise ValueError("Witness rejected an empty or structurally invalid ledger")
        if self.trust["witness"]["key_id"] in self.trust["revoked_key_ids"]:
            raise ValueError("Witness key is revoked")
        with closing(self.connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            previous = db.execute("SELECT height, head, payload FROM checkpoints ORDER BY height DESC LIMIT 1").fetchone()
            start = 0
            if previous:
                height, head, payload = previous
                if len(blocks) <= height or blocks[height]["block_hash"] != head:
                    raise ValueError("Witness rejected a rollback or conflicting history")
                if height == len(blocks) - 1:
                    db.commit()
                    return strict_json(payload)
                start = height + 1
            for index in range(start, len(blocks)):
                evidence = verify_block_credential(blocks[index], credentials[index], self.trust, self.policy, allow_issuer_only=self.policy["profile"] == "issuer-only")
                if not evidence["valid"]:
                    raise ValueError(f"Witness rejected credential at height {index}: {evidence['errors']}")
            unsigned = {"schema": "governance-witness-checkpoint-v1", "ledger_id": self.trust["ledger_id"], "height": len(blocks) - 1, "block_hash": blocks[-1]["block_hash"], "witness_key_id": self.trust["witness"]["key_id"], "issued_at": utc_now()}
            checkpoint = {**unsigned, "signature": sign(self.key, unsigned)}
            db.execute("INSERT INTO checkpoints VALUES (?, ?, ?, ?)", (unsigned["height"], unsigned["ledger_id"], unsigned["block_hash"], canonical(checkpoint)))
            db.commit()
            return checkpoint
