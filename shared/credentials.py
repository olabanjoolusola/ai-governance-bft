"""W3C Verifiable Credential issuance for governance decisions.

The credential follows the W3C Verifiable Credentials Data Model 2.0.
Its Data Integrity proof uses the eddsa-jcs-2022 cryptosuite: the proof
configuration and unsecured credential are JCS-canonicalized, hashed,
concatenated, and signed with Ed25519.
"""

import hashlib
import json
from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from shared.crypto import canonical_bytes, public_key_bytes, sha256_hex


VC_CONTEXT = "https://www.w3.org/ns/credentials/v2"
GOVERNANCE_CONTEXT = {
    "AIGovernanceCredential": (
        "https://example.org/ai-governance#AIGovernanceCredential"
    ),
    "governanceDecision": (
        "https://example.org/ai-governance#governanceDecision"
    ),
    "model": "https://example.org/ai-governance#model",
    "validatorEvidence": (
        "https://example.org/ai-governance#validatorEvidence"
    ),
    "ledgerReference": (
        "https://example.org/ai-governance#ledgerReference"
    ),
}
BASE58_ALPHABET = (
    "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
)


def base58btc_encode(value: bytes) -> str:
    number = int.from_bytes(value, "big")
    encoded = ""
    while number:
        number, remainder = divmod(number, 58)
        encoded = BASE58_ALPHABET[remainder] + encoded

    leading_zeroes = len(value) - len(value.lstrip(b"\x00"))
    return "1" * leading_zeroes + (encoded or "")


def did_key(private_key: Ed25519PrivateKey) -> str:
    # 0xed01 is the multicodec prefix for an Ed25519 public key.
    fingerprint = "z" + base58btc_encode(
        b"\xed\x01" + public_key_bytes(private_key)
    )
    return f"did:key:{fingerprint}"


def verification_method(issuer_did: str) -> str:
    fingerprint = issuer_did.removeprefix("did:key:")
    return f"{issuer_did}#{fingerprint}"


def _proof_input(document: dict, proof: dict) -> bytes:
    proof_configuration = {
        "@context": document["@context"],
        **{
            key: value
            for key, value in proof.items()
            if key != "proofValue"
        },
    }
    proof_hash = hashlib.sha256(
        canonical_bytes(proof_configuration)
    ).digest()
    document_hash = hashlib.sha256(
        canonical_bytes(document)
    ).digest()
    return proof_hash + document_hash


def issue_governance_credential(
    private_key: Ed25519PrivateKey,
    request: Any,
    approved_votes: list[dict],
    required_quorum: int,
    ledger_height: int,
    previous_hash: str,
) -> dict:
    issued_at = datetime.now(timezone.utc).isoformat()
    issuer_did = did_key(private_key)
    credential_id = f"urn:uuid:{uuid4()}"

    evidence = []
    for vote in sorted(
        approved_votes,
        key=lambda item: item["validator_id"],
    ):
        evidence.append(
            {
                "validatorId": vote["validator_id"],
                "authority": vote["authority"],
                "decision": vote["decision"],
                "voteHash": sha256_hex(vote),
                "signature": vote["signature"],
            }
        )

    credential = {
        "@context": [VC_CONTEXT, GOVERNANCE_CONTEXT],
        "id": credential_id,
        "type": [
            "VerifiableCredential",
            "AIGovernanceCredential",
        ],
        "issuer": issuer_did,
        "validFrom": issued_at,
        "credentialSubject": {
            "id": (
                f"urn:ai-model:{request.model_record.model_id}:"
                f"{request.model_record.version}"
            ),
            "model": {
                "modelId": request.model_record.model_id,
                "version": request.model_record.version,
                "recordHash": request.record_hash,
                "artifactHash": request.model_record.artifact_hash,
                "riskClass": request.model_record.risk_class,
            },
            "governanceDecision": {
                "requestId": request.request_id,
                "policyId": request.policy_id,
                "policyVersion": request.policy_version,
                "decision": "approved",
                "requiredQuorum": required_quorum,
                "approvalCount": len(approved_votes),
                "validatorEvidence": evidence,
            },
            "ledgerReference": {
                "height": ledger_height,
                "previousHash": previous_hash,
            },
        },
    }

    proof = {
        "type": "DataIntegrityProof",
        "cryptosuite": "eddsa-jcs-2022",
        "created": issued_at,
        "verificationMethod": verification_method(issuer_did),
        "proofPurpose": "assertionMethod",
    }
    signature = private_key.sign(_proof_input(credential, proof))
    proof["proofValue"] = "z" + base58btc_encode(signature)
    credential["proof"] = proof
    return credential


def base58btc_decode(value: str) -> bytes:
    number = 0
    for character in value:
        number = number * 58 + BASE58_ALPHABET.index(character)
    decoded = (
        number.to_bytes((number.bit_length() + 7) // 8, "big")
        if number
        else b""
    )
    leading_zeroes = len(value) - len(value.lstrip("1"))
    return b"\x00" * leading_zeroes + decoded


def verify_governance_credential(
    credential: dict,
    expected_issuer: str,
    public_key,
    expected_record_hash: str | None = None,
) -> dict:
    errors = []
    required_fields = {
        "@context",
        "id",
        "type",
        "issuer",
        "validFrom",
        "credentialSubject",
        "proof",
    }
    missing = sorted(required_fields - set(credential))
    if missing:
        errors.append(f"Missing required fields: {', '.join(missing)}")

    if credential.get("issuer") != expected_issuer:
        errors.append("Credential issuer does not match the pinned issuer")

    contexts = credential.get("@context", [])
    if not contexts or contexts[0] != VC_CONTEXT:
        errors.append("W3C VC Data Model 2.0 context is missing")

    types = credential.get("type", [])
    if "VerifiableCredential" not in types:
        errors.append("VerifiableCredential type is missing")

    subject = credential.get("credentialSubject", {})
    actual_record_hash = subject.get("model", {}).get("recordHash")
    if (
        expected_record_hash is not None
        and actual_record_hash != expected_record_hash
    ):
        errors.append("Credential model-record hash does not match")

    proof = credential.get("proof", {})
    if proof.get("type") != "DataIntegrityProof":
        errors.append("Unsupported proof type")
    if proof.get("cryptosuite") != "eddsa-jcs-2022":
        errors.append("Unsupported cryptosuite")
    if proof.get("proofPurpose") != "assertionMethod":
        errors.append("Unsupported proof purpose")
    expected_method = verification_method(expected_issuer)
    if proof.get("verificationMethod") != expected_method:
        errors.append("Verification method does not match the issuer")

    try:
        proof_value = proof["proofValue"]
        if not proof_value.startswith("z"):
            raise ValueError("proofValue is not base58btc multibase")
        signature = base58btc_decode(proof_value[1:])
        unsecured = deepcopy(credential)
        unsecured.pop("proof", None)
        public_key.verify(signature, _proof_input(unsecured, proof))
    except Exception:
        errors.append("Credential proof is invalid")

    return {
        "valid": not errors,
        "credential_id": credential.get("id"),
        "issuer": credential.get("issuer"),
        "record_hash": actual_record_hash,
        "errors": errors,
    }


def credential_file_path(directory: Path, credential_id: str) -> Path:
    return directory / f"{sha256_hex(credential_id.encode('utf-8'))}.json"


def save_credential(directory: Path, credential: dict) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    path = credential_file_path(directory, credential["id"])
    temporary_path = path.with_suffix(".tmp")
    temporary_path.write_text(
        json.dumps(credential, indent=2, sort_keys=True)
        + "\n",
        encoding="utf-8",
    )
    temporary_path.replace(path)
    return path
