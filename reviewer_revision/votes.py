"""Complete signed endorsements and a configurable approval decision."""

import sqlite3
from contextlib import closing
from pathlib import Path

from reviewer_revision.crypto import canonical, digest, did_for_key, public_b64, sign, strict_json, verify
from reviewer_revision.profiles import evaluate_rules, required_rule_ids
from reviewer_revision.requests import binding


BINDING_FIELDS = ("request_id", "ledger_id", "record_hash", "artifact_hash", "policy_id", "policy_version", "policy_hash")
PAYLOAD_FIELDS = {"schema", "validator_id", "authority", "policy_scope", "key_id", *BINDING_FIELDS, "decision", "rule_results"}


def make_vote(identifier: str, key, request_binding: dict, rule_results: list[dict], trust: dict) -> dict:
    entry = trust["validators"][identifier]
    if public_b64(key) != entry["public_key"]:
        raise ValueError("Signing key does not match the pinned validator identity")
    payload = {
        "schema": "governance-endorsement-v2", "validator_id": identifier,
        "authority": entry["authority"], "policy_scope": entry["scope"], "key_id": did_for_key(key),
        **request_binding,
        "decision": "approve" if all(result["passed"] for result in rule_results) else "reject",
        "rule_results": rule_results,
    }
    return {**payload, "signature": sign(key, payload)}


def authenticate_vote(vote: dict, expected_binding: dict | None, policy: dict, trust: dict):
    if not isinstance(vote, dict) or set(vote) != PAYLOAD_FIELDS | {"signature"}:
        raise ValueError("Malformed endorsement")
    identifier = vote["validator_id"]
    if not isinstance(identifier, str) or identifier not in trust["validators"]:
        raise ValueError("Untrusted validator")
    entry = trust["validators"][identifier]
    if vote["schema"] != "governance-endorsement-v2" or vote["authority"] != entry["authority"] or vote["policy_scope"] != entry["scope"] or vote["key_id"] != entry["key_id"]:
        raise ValueError("Validator identity, key, or scope mismatch")
    if entry["key_id"] in trust["revoked_key_ids"]:
        raise ValueError("Revoked validator key")
    payload = {name: value for name, value in vote.items() if name != "signature"}
    if not verify(entry["public_key"], payload, vote["signature"]):
        raise ValueError("Invalid endorsement signature")
    if (vote["policy_id"], vote["policy_version"], vote["policy_hash"]) != (policy["policy_id"], policy["policy_version"], digest(policy)):
        raise ValueError("Endorsement policy mismatch")
    if vote["ledger_id"] != trust["ledger_id"]:
        raise ValueError("Endorsement ledger identity mismatch")
    if expected_binding is not None and any(vote[field] != expected_binding[field] for field in BINDING_FIELDS):
        raise ValueError("Endorsement does not bind to the expected request, record, and artifact")
    for field in BINDING_FIELDS:
        if not isinstance(vote[field], str):
            raise ValueError("Invalid endorsement binding")
    for field in ("record_hash", "artifact_hash", "policy_hash"):
        if len(vote[field]) != 64 or any(char not in "0123456789abcdef" for char in vote[field]):
            raise ValueError("Malformed digest in endorsement")
    results = vote["rule_results"]
    if not isinstance(results, list) or any(not isinstance(result, dict) or set(result) != {"rule_id", "passed"} or type(result["passed"]) is not bool for result in results):
        raise ValueError("Malformed rule results")
    if [result["rule_id"] for result in results] != required_rule_ids(policy, identifier):
        raise ValueError("Endorsement rule identifiers do not match the pinned policy")
    expected_decision = "approve" if all(result["passed"] for result in results) else "reject"
    if vote["decision"] != expected_decision:
        raise ValueError("Decision does not match the signed rule results")
    return identifier


def assess_votes(votes: list, expected_binding: dict, policy: dict, trust: dict) -> dict:
    accepted = {}
    conflicts = set()
    duplicates = 0
    invalid = []
    for vote in votes:
        try:
            identifier = authenticate_vote(vote, expected_binding, policy, trust)
            if identifier in accepted:
                if digest(accepted[identifier]) == digest(vote):
                    duplicates += 1
                else:
                    conflicts.add(identifier)
            else:
                accepted[identifier] = vote
        except (ValueError, KeyError, TypeError, UnicodeError) as exc:
            invalid.append(str(exc))
    for identifier in conflicts:
        accepted.pop(identifier, None)
    approvals = sorted(key for key, vote in accepted.items() if vote["decision"] == "approve")
    rejects = sorted(key for key, vote in accepted.items() if vote["decision"] == "reject")
    mandatory = set(policy["mandatory_validators"])
    q = policy["required_quorum"]
    missing_mandatory = sorted(mandatory - set(approvals) - set(rejects))
    missing = sorted(set(trust["validators"]) - set(accepted))
    if mandatory.intersection(rejects):
        status, reason = "rejected", "mandatory_review_rejected"
    elif len(approvals) >= q and mandatory.issubset(approvals):
        status, reason = "approved", "required_authenticated_endorsements"
    elif len(trust["validators"]) - len(rejects) < q:
        status, reason = "rejected", "insufficient_possible_approvals"
    else:
        status, reason = "pending", "missing_mandatory_review" if missing_mandatory else "insufficient_authenticated_approvals"
    return {
        "status": status, "reason": reason, "approvals": approvals, "rejections": rejects,
        "missing": missing, "missing_mandatory": missing_mandatory, "invalid": invalid,
        "equivocators": sorted(conflicts), "duplicates": duplicates,
        "accepted_votes": [accepted[name] for name in sorted(accepted)],
    }


def observe_equivocation(votes: list, policy: dict, trust: dict) -> list[dict]:
    """Detect conflicts only when both authentic transcripts are presented."""
    seen = {}
    conflicts = []
    for vote in votes:
        try:
            identifier = authenticate_vote(vote, None, policy, trust)
        except (ValueError, KeyError, TypeError):
            continue
        key = (identifier, vote["ledger_id"], vote["request_id"])
        if key in seen and digest(seen[key]) != digest(vote):
            conflicts.append({"validator_id": identifier, "request_id": vote["request_id"], "first": seen[key], "second": vote})
        else:
            seen[key] = vote
    return conflicts


class VoteStore:
    """Honest validators persist at most one signed payload per request ID."""

    def __init__(self, path: Path):
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        with closing(self.connect()) as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("CREATE TABLE IF NOT EXISTS votes (ledger_id TEXT NOT NULL, request_id TEXT NOT NULL, payload BLOB NOT NULL, PRIMARY KEY (ledger_id, request_id))")

    def connect(self):
        return sqlite3.connect(self.path, timeout=10, isolation_level=None)

    def review(self, identifier: str, key, request: dict, documents: dict, policy: dict, trust: dict) -> dict:
        expected = binding(request)
        with closing(self.connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            existing = db.execute("SELECT payload FROM votes WHERE ledger_id=? AND request_id=?", (request["ledger_id"], request["request_id"])).fetchone()
            if existing:
                vote = strict_json(existing[0])
                if any(vote[field] != expected[field] for field in BINDING_FIELDS):
                    raise ValueError("Conflicting request identifier already reviewed")
                db.commit()
                return vote
            vote = make_vote(identifier, key, expected, evaluate_rules(policy, identifier, request["model_record"], documents), trust)
            db.execute("INSERT INTO votes VALUES (?, ?, ?)", (request["ledger_id"], request["request_id"], canonical(vote)))
            db.commit()
            return vote
