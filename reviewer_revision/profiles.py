"""Versioned trust profiles and explicitly synthetic policy checks."""

from copy import deepcopy
from pathlib import Path
from uuid import UUID

from reviewer_revision.crypto import digest, did_for_key, public_from_b64, strict_json, unb64


VALIDATORS = {
    "federal": {"authority": "Simulated Federal Reviewer", "scope": "federal-policy"},
    "state": {"authority": "Simulated State Reviewer", "scope": "state-policy"},
    "industry": {"authority": "Simulated Industry Reviewer", "scope": "industry-policy"},
    "responsible-ai": {"authority": "Simulated Responsible-AI Reviewer", "scope": "responsible-ai-policy"},
}
PROFILES = ("equal-quorum", "mandatory-quorum", "all-required", "issuer-only")

COMMON_RULES = [
    {"id": "C1", "field": "risk_class", "op": "not_equal", "value": "prohibited", "source": "record"},
    {"id": "C2", "document": "model_card", "field": "intended_use_documented", "op": "equals", "value": True},
]

SCOPE_RULES = {
    "federal": [
        {"id": "F1", "document": "legal_review", "field": "legal_basis_documented", "op": "equals", "value": True},
        {"id": "F2", "document": "legal_review", "field": "risk_management_documented", "op": "equals", "value": True},
    ],
    "state": [
        {"id": "S1", "document": "dataset_statement", "field": "data_provenance_documented", "op": "equals", "value": True},
        {"id": "S2", "document": "dataset_statement", "field": "privacy_review_documented", "op": "equals", "value": True},
    ],
    "industry": [
        {"id": "I1", "document": "validation_report", "field": "accuracy_ppm", "op": "min", "value": 850000},
        {"id": "I2", "document": "validation_report", "field": "robustness_test_documented", "op": "equals", "value": True},
    ],
    "responsible-ai": [
        {"id": "R1", "document": "responsible_ai_report", "field": "fairness_gap_ppm", "op": "max", "value": 100000},
        {"id": "R2", "document": "responsible_ai_report", "field": "human_oversight_documented", "op": "equals", "value": True},
    ],
}


def make_policy(profile: str) -> dict:
    """Threshold and mandatory roles are experiment settings, not legal rules."""
    if profile not in PROFILES:
        raise ValueError(f"Unsupported policy profile: {profile}")
    return {
        "schema": "synthetic-ai-review-policy-v2",
        "policy_id": "AI-GOV-DEMO",
        "policy_version": "2026.2",
        "profile": profile,
        "required_quorum": 0 if profile == "issuer-only" else 4 if profile == "all-required" else 3,
        "mandatory_validators": ["federal", "state"] if profile == "mandatory-quorum" else list(VALIDATORS) if profile == "all-required" else [],
        "common_rules": deepcopy(COMMON_RULES),
        "scope_rules": deepcopy(SCOPE_RULES),
        "interpretation": "Illustrative checks of submitted evidence; no determination of legal compliance.",
    }


def validate_policy(policy: dict):
    if not isinstance(policy, dict) or policy.get("schema") != "synthetic-ai-review-policy-v2":
        raise ValueError("Unsupported policy schema")
    if policy.get("profile") not in PROFILES:
        raise ValueError("Unknown profile")
    # These versioned experiment policies are deliberately pinned to the exact
    # implemented rule sets. A future version requires a new explicit profile.
    if digest(policy) != digest(make_policy(policy["profile"])):
        raise ValueError("Policy differs from the implemented, versioned profile")
    return policy


def validate_trust(trust: dict):
    if not isinstance(trust, dict) or trust.get("schema") != "governance-trust-v2":
        raise ValueError("Unsupported trust registry")
    if not isinstance(trust.get("ledger_id"), str) or trust["ledger_id"] != "urn:uuid:" + str(UUID(trust["ledger_id"].removeprefix("urn:uuid:"))):
        raise ValueError("Invalid pinned ledger identity")
    if set(trust["validators"]) != set(VALIDATORS):
        raise ValueError("Trust registry must contain the four configured simulated roles")
    keys = set()
    for identifier, role in VALIDATORS.items():
        entry = trust["validators"][identifier]
        if any(entry.get(field) != value for field, value in role.items()):
            raise ValueError("Validator identity/scope does not match the configured role")
        raw = unb64(entry["public_key"], 32)
        if raw in keys:
            raise ValueError("Duplicate trusted public keys")
        if entry["key_id"] != did_for_key(public_from_b64(entry["public_key"])):
            raise ValueError("Invalid validator key identifier")
        keys.add(raw)
    for role in ("issuer", "witness"):
        entry = trust[role]
        raw = unb64(entry["public_key"], 32)
        if raw in keys or entry["key_id"] != did_for_key(public_from_b64(entry["public_key"])):
            raise ValueError("Issuer, witness, and validators require distinct pinned identities")
        keys.add(raw)
    for field in ("revoked_key_ids", "revoked_credential_ids"):
        if not isinstance(trust.get(field), list) or any(not isinstance(item, str) for item in trust[field]):
            raise ValueError("Invalid local revocation list")
    return trust


def read_policy(path: Path):
    return validate_policy(strict_json(path.read_bytes()))


def read_trust(path: Path):
    return validate_trust(strict_json(path.read_bytes()))


def rules_for(policy: dict, identifier: str):
    return policy["common_rules"] + policy["scope_rules"][identifier]


def evaluate_rules(policy: dict, identifier: str, record: dict, documents: dict) -> list[dict]:
    results = []
    for rule in rules_for(policy, identifier):
        source = record if rule.get("source") == "record" else documents.get(rule["document"], {})
        candidate = source.get(rule["field"]) if isinstance(source, dict) else None
        value = rule["value"]
        passed = False
        if type(candidate) is type(value):
            if rule["op"] == "equals":
                passed = candidate == value
            elif rule["op"] == "not_equal":
                passed = candidate != value
            elif rule["op"] == "min":
                passed = value <= candidate <= 1_000_000
            elif rule["op"] == "max":
                passed = 0 <= candidate <= value
        results.append({"rule_id": rule["id"], "passed": passed})
    return results


def required_rule_ids(policy: dict, identifier: str):
    return [rule["id"] for rule in rules_for(policy, identifier)]
