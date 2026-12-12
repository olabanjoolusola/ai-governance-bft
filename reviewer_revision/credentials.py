"""Portable evidence verification without any private key or coordinator API."""

import hashlib
from copy import deepcopy
from datetime import datetime, timezone
from uuid import UUID, uuid4

from cryptography.exceptions import InvalidSignature

from reviewer_revision.crypto import canonical, digest, did_for_key, multibase_signature, public_from_b64, base58btc_encode
from reviewer_revision.profiles import validate_policy, validate_trust, evaluate_rules, required_rule_ids, VALIDATORS
from reviewer_revision.requests import ModelRecord, binding, parse_request
from reviewer_revision.votes import assess_votes


VC_CONTEXT = "https://www.w3.org/ns/credentials/v2"
NS = "https://example.org/ai-governance/v2#"
CONTEXT = [VC_CONTEXT, {
    "AIGovernanceCredential": NS + "AIGovernanceCredential",
    "modelRecord": {"@id": NS + "modelRecord", "@type": "@json"},
    "governanceDecision": {"@id": NS + "governanceDecision", "@type": "@json"},
    "ledgerReference": {"@id": NS + "ledgerReference", "@type": "@json"},
}]


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def valid_timestamp(value):
    if not isinstance(value, str):
        raise ValueError("Expected a datetime string")
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.utcoffset() is None:
        raise ValueError("Datetime must include its timezone")
    return parsed


def proof_input(document: dict, proof_options: dict) -> bytes:
    options = {name: value for name, value in proof_options.items() if name != "proofValue"}
    return hashlib.sha256(canonical(options)).digest() + hashlib.sha256(canonical(document)).digest()


def add_issuer_proof(document: dict, key, *, created: str | None = None) -> dict:
    unsecured = deepcopy(document)
    unsecured.pop("proof", None)
    issuer = did_for_key(key)
    proof = {
        "type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022", "created": created or utc_now(),
        "verificationMethod": issuer + "#" + issuer.removeprefix("did:key:"),
        "proofPurpose": "assertionMethod", "@context": deepcopy(unsecured["@context"]),
    }
    proof["proofValue"] = "z" + base58btc_encode(key.sign(proof_input(unsecured, proof)))
    return {**unsecured, "proof": proof}


def check_issuer_proof(credential: dict, pinned: dict) -> None:
    proof = credential["proof"]
    if not isinstance(proof, dict) or set(proof) != {"type", "cryptosuite", "created", "verificationMethod", "proofPurpose", "@context", "proofValue"}:
        raise ValueError("Unsupported proof structure")
    public = public_from_b64(pinned["public_key"])
    issuer = did_for_key(public)
    if pinned["key_id"] != issuer or credential["issuer"] != issuer:
        raise ValueError("Issuer does not match the externally pinned key")
    if (proof["type"], proof["cryptosuite"], proof["proofPurpose"]) != ("DataIntegrityProof", "eddsa-jcs-2022", "assertionMethod") or proof["verificationMethod"] != issuer + "#" + issuer.removeprefix("did:key:"):
        raise ValueError("Unexpected Data Integrity proof options")
    if proof["@context"] != credential["@context"]:
        raise ValueError("Unexpected proof context")
    valid_timestamp(proof["created"])
    document = {name: value for name, value in credential.items() if name != "proof"}
    try:
        public.verify(multibase_signature(proof["proofValue"]), proof_input(document, proof))
    except InvalidSignature as exc:
        raise ValueError("Invalid issuer proof") from exc


def issue_credential(key, request: dict, policy: dict, trust: dict, assessment: dict, height: int, previous_hash: str) -> dict:
    if assessment["status"] != "approved":
        raise ValueError("Cannot issue an approval credential for a nonapproved request")
    if did_for_key(key) != trust["issuer"]["key_id"]:
        raise ValueError("Wrong issuer key")
    record = request["model_record"]
    decision = {
        **binding(request), "decision": "approved", "profile": policy["profile"],
        "requiredQuorum": policy["required_quorum"], "mandatoryValidators": policy["mandatory_validators"],
        "approvalCount": len(assessment["approvals"]), "rejectionCount": len(assessment["rejections"]),
        "validatorEvidence": [{"voteHash": digest(vote), "vote": vote} for vote in assessment["accepted_votes"]],
        "attestationScope": "synthetic-policy-review; no legal compliance determination",
    }
    if policy["profile"] == "issuer-only":
        decision["issuerRuleResults"] = assessment["issuer_rule_results"]
    issued = utc_now()
    document = {
        "@context": deepcopy(CONTEXT), "id": f"urn:uuid:{uuid4()}",
        "type": ["VerifiableCredential", "AIGovernanceCredential"], "issuer": did_for_key(key), "validFrom": issued,
        "credentialSubject": {
            "id": f"urn:ai-model:{record['model_id']}:{record['version']}", "modelRecord": record,
            "governanceDecision": decision,
            "ledgerReference": {"ledgerId": trust["ledger_id"], "height": height, "previousHash": previous_hash},
        },
    }
    return add_issuer_proof(document, key, created=issued)


def verify_credential(credential: dict, trust: dict, policy: dict, *, expected_record_hash=None, expected_request_id=None, expected_artifact: bytes | None = None, original_request: dict | None = None, allow_issuer_only=False, at_time=None) -> dict:
    """Require a trust/policy bundle obtained independently from the credential.

    The default rejects issuer-only credentials, even with a valid issuer proof.
    If original_request is supplied, recompute artifact/evidence digests and check
    the deterministic rule results. Otherwise evidence content is not assessed.
    """
    result = {"valid": False, "issuer_proof_valid": False, "endorsements_valid": False, "evidence_content_checked": False, "artifact_checked": False, "errors": [], "approval_count": 0, "rejection_count": 0}
    try:
        validate_trust(trust)
        validate_policy(policy)
        if not isinstance(credential, dict) or set(credential) != {"@context", "id", "type", "issuer", "validFrom", "credentialSubject", "proof"}:
            raise ValueError("Unsupported governance credential schema")
        result["credential_id"] = credential["id"]
        uuid_value = UUID(credential["id"].removeprefix("urn:uuid:"))
        if credential["id"] != f"urn:uuid:{uuid_value}":
            raise ValueError("Invalid credential identifier")
        if credential["@context"] != CONTEXT or credential["type"] != ["VerifiableCredential", "AIGovernanceCredential"]:
            raise ValueError("Unexpected credential contexts or type")
        check_issuer_proof(credential, trust["issuer"])
        result["issuer_proof_valid"] = True
        if trust["issuer"]["key_id"] in trust["revoked_key_ids"] or credential["id"] in trust["revoked_credential_ids"]:
            raise ValueError("Credential or issuer key is revoked by the relying-party trust snapshot")
        if valid_timestamp(credential["validFrom"]) > (at_time or datetime.now(timezone.utc)):
            raise ValueError("Credential is not yet valid")
        subject = credential["credentialSubject"]
        if set(subject) != {"id", "modelRecord", "governanceDecision", "ledgerReference"}:
            raise ValueError("Unsupported credential subject")
        record = ModelRecord.model_validate(subject["modelRecord"]).model_dump()
        if subject["id"] != f"urn:ai-model:{record['model_id']}:{record['version']}":
            raise ValueError("Wrong model subject identifier")
        decision = subject["governanceDecision"]
        required_fields = {"request_id", "ledger_id", "record_hash", "artifact_hash", "policy_id", "policy_version", "policy_hash", "decision", "profile", "requiredQuorum", "mandatoryValidators", "approvalCount", "rejectionCount", "validatorEvidence", "attestationScope"}
        if policy["profile"] == "issuer-only":
            required_fields.add("issuerRuleResults")
        if not isinstance(decision, dict) or set(decision) != required_fields:
            raise ValueError("Malformed governance decision")
        if decision["decision"] != "approved" or decision["attestationScope"] != "synthetic-policy-review; no legal compliance determination":
            raise ValueError("Unexpected attestation semantics")
        if (decision["policy_id"], decision["policy_version"], decision["policy_hash"], decision["profile"]) != (policy["policy_id"], policy["policy_version"], digest(policy), policy["profile"]):
            raise ValueError("Decision policy does not match relying-party policy")
        if type(decision["requiredQuorum"]) is not int or decision["requiredQuorum"] != policy["required_quorum"] or decision["mandatoryValidators"] != policy["mandatory_validators"]:
            raise ValueError("Credential attempts to change the pinned approval policy")
        if not isinstance(decision["request_id"], str) or not decision["request_id"] or len(decision["request_id"]) > 128:
            raise ValueError("Invalid signed request identifier")
        if decision["record_hash"] != digest(record) or decision["artifact_hash"] != record["artifact_hash"]:
            raise ValueError("Model record or artifact commitment does not match")
        if expected_record_hash is not None and expected_record_hash != decision["record_hash"]:
            raise ValueError("Wrong externally expected model-record hash")
        if expected_request_id is not None and expected_request_id != decision["request_id"]:
            raise ValueError("Wrong externally expected request identifier")
        ledger = subject["ledgerReference"]
        if set(ledger) != {"ledgerId", "height", "previousHash"} or ledger["ledgerId"] != trust["ledger_id"] or decision["ledger_id"] != trust["ledger_id"] or type(ledger["height"]) is not int or ledger["height"] < 0 or not isinstance(ledger["previousHash"], str) or len(ledger["previousHash"]) != 64 or any(char not in "0123456789abcdef" for char in ledger["previousHash"]):
            raise ValueError("Invalid ledger reference")
        expected_binding = {name: decision[name] for name in ("request_id", "ledger_id", "record_hash", "artifact_hash", "policy_id", "policy_version", "policy_hash")}
        rows = decision["validatorEvidence"]
        if not isinstance(rows, list) or len(rows) > len(trust["validators"]):
            raise ValueError("Unexpected validator evidence count")
        votes = []
        for row in rows:
            if not isinstance(row, dict) or set(row) != {"voteHash", "vote"} or digest(row["vote"]) != row["voteHash"]:
                raise ValueError("Endorsement hash mismatch")
            votes.append(row["vote"])
        assessment = assess_votes(votes, expected_binding, policy, trust)
        if assessment["invalid"] or assessment["equivocators"] or assessment["duplicates"]:
            raise ValueError("Invalid, repeated, or equivocating endorsements: " + "; ".join(assessment["invalid"]))
        counts = (decision["approvalCount"], decision["rejectionCount"])
        actual_counts = (len(assessment["approvals"]), len(assessment["rejections"]))
        if any(type(count) is not int for count in counts) or counts != actual_counts:
            raise ValueError("Declared counts disagree with authenticated endorsements")
        result["approval_count"], result["rejection_count"] = actual_counts
        if policy["profile"] == "issuer-only":
            if not allow_issuer_only or votes:
                raise ValueError("Issuer-only baseline is not a multi-validator credential")
            rules = decision["issuerRuleResults"]
            if not isinstance(rules, dict) or set(rules) != set(VALIDATORS):
                raise ValueError("Incomplete issuer-only rule results")
            for identifier, rows in rules.items():
                if not isinstance(rows, list) or any(not isinstance(row, dict) or set(row) != {"rule_id", "passed"} or row["passed"] is not True for row in rows) or [row["rule_id"] for row in rows] != required_rule_ids(policy, identifier):
                    raise ValueError("Incomplete issuer-only rule results")
        elif assessment["status"] != "approved":
            raise ValueError("Authenticated endorsements do not satisfy the pinned policy: " + assessment["reason"])
        else:
            result["endorsements_valid"] = True
        if expected_artifact is not None:
            if digest(expected_artifact) != record["artifact_hash"]:
                raise ValueError("Presented model bytes differ from the attested artifact")
            result["artifact_checked"] = True
        if original_request is not None:
            request, documents = parse_request(original_request, policy, trust["ledger_id"])
            if binding(request) != expected_binding or request["model_record"] != record:
                raise ValueError("Presented request differs from the attested record")
            for vote in votes:
                if vote["rule_results"] != evaluate_rules(policy, vote["validator_id"], record, documents):
                    raise ValueError("Signed rule results differ from independent evaluation of provided evidence")
            if policy["profile"] == "issuer-only" and decision["issuerRuleResults"] != {name: evaluate_rules(policy, name, record, documents) for name in VALIDATORS}:
                raise ValueError("Issuer-only results differ from the evidence")
            result["artifact_checked"] = result["evidence_content_checked"] = True
        result["valid"] = True
    except (ValueError, KeyError, TypeError, UnicodeError, AttributeError) as exc:
        result["errors"].append(str(exc))
    return result
