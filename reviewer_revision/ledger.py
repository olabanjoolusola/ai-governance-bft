"""Coordinator-local transactional log; no distributed consensus claims."""

import sqlite3
from contextlib import closing
from pathlib import Path

from reviewer_revision.credentials import issue_credential, utc_now, verify_credential
from reviewer_revision.crypto import canonical, digest, strict_json
from reviewer_revision.profiles import validate_policy, validate_trust
from reviewer_revision.requests import binding


GENESIS = "0" * 64
BLOCK_FIELDS = {"schema", "ledger_id", "height", "previous_hash", "request_id", "record_hash", "artifact_hash", "policy_hash", "profile", "credential_id", "credential_hash", "issuer", "committed_at", "block_hash"}


def make_block(credential: dict, trust: dict) -> dict:
    subject = credential["credentialSubject"]
    decision = subject["governanceDecision"]
    link = subject["ledgerReference"]
    block = {
        "schema": "governance-audit-block-v2", "ledger_id": trust["ledger_id"], "height": link["height"], "previous_hash": link["previousHash"],
        "request_id": decision["request_id"], "record_hash": decision["record_hash"], "artifact_hash": decision["artifact_hash"], "policy_hash": decision["policy_hash"],
        "profile": decision["profile"], "credential_id": credential["id"], "credential_hash": digest(credential), "issuer": credential["issuer"], "committed_at": utc_now(),
    }
    return {**block, "block_hash": digest(block)}


def verify_chain(blocks: list, ledger_id: str) -> dict:
    previous = GENESIS
    requests = set()
    credentials = set()
    try:
        if not isinstance(blocks, list):
            raise ValueError("Ledger must be an ordered list")
        for height, block in enumerate(blocks):
            if not isinstance(block, dict) or set(block) != BLOCK_FIELDS or block["schema"] != "governance-audit-block-v2" or block["ledger_id"] != ledger_id:
                raise ValueError("Unexpected ledger block schema or identity")
            if type(block["height"]) is not int or block["height"] != height or block["previous_hash"] != previous:
                raise ValueError("Incorrect height or previous hash")
            if digest({name: value for name, value in block.items() if name != "block_hash"}) != block["block_hash"]:
                raise ValueError("Block hash mismatch")
            if block["request_id"] in requests or block["credential_id"] in credentials:
                raise ValueError("Duplicate committed request or credential identifier")
            requests.add(block["request_id"])
            credentials.add(block["credential_id"])
            previous = block["block_hash"]
        return {"valid": True, "block_count": len(blocks), "latest_hash": previous, "errors": []}
    except (ValueError, KeyError, TypeError, UnicodeError) as exc:
        return {"valid": False, "block_count": len(blocks) if isinstance(blocks, list) else None, "errors": [str(exc)]}


def verify_block_credential(block: dict, credential: dict, trust: dict, policy: dict, **options) -> dict:
    result = verify_credential(credential, trust, policy, **options)
    if not result["valid"]:
        return result
    try:
        subject = credential["credentialSubject"]
        expected = make_block(credential, trust)
        for name in BLOCK_FIELDS - {"committed_at", "block_hash"}:
            if block[name] != expected[name]:
                raise ValueError(f"Credential/ledger mismatch: {name}")
        if digest({name: value for name, value in block.items() if name != "block_hash"}) != block["block_hash"]:
            raise ValueError("Incorrect block digest")
        if subject["ledgerReference"]["ledgerId"] != trust["ledger_id"]:
            raise ValueError("Incorrect ledger identity")
        result["ledger_link_valid"] = True
    except (ValueError, KeyError, TypeError) as exc:
        result["valid"] = False
        result["errors"].append(str(exc))
    return result


class CoordinatorStore:
    """A single writer uses SQLite transactions for reservation and commitment.

    Pending/rejected requests are auditable in this local store but do not add
    approval blocks. No recovery of an in-flight decision is claimed; a crash
    can leave its reservation in reviewing state and require administrator review.
    """

    def __init__(self, path: Path, trust: dict, policy: dict):
        self.path = path
        self.trust = validate_trust(trust)
        self.policy = validate_policy(policy)
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        with closing(self.connect()) as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript("""
                CREATE TABLE IF NOT EXISTS config (name TEXT PRIMARY KEY, value TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS requests (request_id TEXT PRIMARY KEY, record_hash TEXT NOT NULL, status TEXT NOT NULL, response BLOB);
                CREATE TABLE IF NOT EXISTS ledger (height INTEGER PRIMARY KEY, request_id TEXT UNIQUE NOT NULL, block_hash TEXT UNIQUE NOT NULL, block BLOB NOT NULL, credential BLOB NOT NULL);
            """)
            configuration = {"ledger_id": trust["ledger_id"], "policy_hash": digest(policy), "issuer_key_id": trust["issuer"]["key_id"], "validator_key_ids": digest({name: value["key_id"] for name, value in trust["validators"].items()})}
            db.execute("BEGIN IMMEDIATE")
            for name, value in configuration.items():
                row = db.execute("SELECT value FROM config WHERE name=?", (name,)).fetchone()
                if row and row[0] != value:
                    raise ValueError("Existing store belongs to a different ledger/policy/key configuration")
                db.execute("INSERT OR IGNORE INTO config VALUES (?,?)", (name, value))
            db.commit()

    def connect(self):
        db = sqlite3.connect(self.path, isolation_level=None, timeout=15)
        db.execute("PRAGMA synchronous=FULL")
        return db

    def reserve(self, request: dict) -> bool:
        with closing(self.connect()) as db:
            row = db.execute("INSERT OR IGNORE INTO requests VALUES (?, ?, 'reviewing', NULL)", (request["request_id"], request["record_hash"]))
            return row.rowcount == 1

    def finalize(self, request: dict, key, assessment: dict, response: dict) -> dict:
        request_id = request["request_id"]
        with closing(self.connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            reserved = db.execute("SELECT status, record_hash FROM requests WHERE request_id=?", (request_id,)).fetchone()
            if reserved != ("reviewing", request["record_hash"]):
                raise ValueError("Request reservation is missing or has already been finalized")
            output = dict(response)
            output.update({"status": assessment["status"], "committed": assessment["status"] == "approved", "credential": None, "block": None})
            if output["committed"]:
                latest = db.execute("SELECT height, block_hash FROM ledger ORDER BY height DESC LIMIT 1").fetchone()
                height, previous = (latest[0] + 1, latest[1]) if latest else (0, GENESIS)
                credential = issue_credential(key, request, self.policy, self.trust, assessment, height, previous)
                block = make_block(credential, self.trust)
                db.execute("INSERT INTO ledger VALUES (?, ?, ?, ?, ?)", (height, request_id, block["block_hash"], canonical(block), canonical(credential)))
                output.update({"credential": credential, "block": block})
            db.execute("UPDATE requests SET status=?, response=? WHERE request_id=?", (assessment["status"], canonical(output), request_id))
            db.commit()
            return output

    def lookup(self, request_id: str):
        with closing(self.connect()) as db:
            row = db.execute("SELECT status, response FROM requests WHERE request_id=?", (request_id,)).fetchone()
            return None if row is None else {"status": row[0], "response": strict_json(row[1]) if row[1] is not None else None}

    def export(self) -> tuple[list, list]:
        with closing(self.connect()) as db:
            rows = db.execute("SELECT block, credential FROM ledger ORDER BY height").fetchall()
            return [strict_json(row[0]) for row in rows], [strict_json(row[1]) for row in rows]

    def counts(self):
        with closing(self.connect()) as db:
            statuses = dict(db.execute("SELECT status, count(*) FROM requests GROUP BY status").fetchall())
            blocks = db.execute("SELECT count(*) FROM ledger").fetchone()[0]
            return {"requests": sum(statuses.values()), "statuses": statuses, "blocks": blocks, "credentials": blocks}
