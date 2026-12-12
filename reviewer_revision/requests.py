"""Hash-bound submitted model artifacts and self-asserted evidence bytes."""

from typing import Annotated, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, ValidationError

from reviewer_revision.crypto import canonical, digest, strict_json, unb64, b64


Hash = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
Identifier = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9.:-]{0,127}$")]
EvidenceName = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_]{0,63}$")]
ArtifactB64 = Annotated[str, StringConstraints(min_length=4, max_length=1_398_104)]
EvidenceB64 = Annotated[str, StringConstraints(min_length=4, max_length=87_384)]


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class EvidenceRef(StrictModel):
    uri: str = Field(min_length=1, max_length=512)
    sha256: Hash


class ModelRecord(StrictModel):
    model_id: Identifier
    version: Identifier
    artifact_hash: Hash
    intended_use: str = Field(min_length=1, max_length=1000)
    risk_class: Literal["minimal", "limited", "high", "prohibited"]
    evidence: dict[EvidenceName, EvidenceRef] = Field(max_length=16)


class ReviewRequest(StrictModel):
    request_id: Identifier
    ledger_id: str = Field(min_length=45, max_length=45)
    record_hash: Hash
    policy_id: Identifier
    policy_version: Identifier
    policy_hash: Hash
    model_record: ModelRecord
    artifact_b64: ArtifactB64
    evidence_b64: dict[EvidenceName, EvidenceB64] = Field(max_length=16)


def parse_request(raw: dict | bytes, policy: dict, expected_ledger_id: str | None = None):
    if isinstance(raw, bytes):
        if len(raw) > 3_000_000:
            raise ValueError("Request exceeds the demonstration size limit")
        raw = strict_json(raw)
    request = ReviewRequest.model_validate(raw).model_dump()
    canonical(request)
    ledger_id = request["ledger_id"]
    if ledger_id != "urn:uuid:" + str(UUID(ledger_id.removeprefix("urn:uuid:"))) or (expected_ledger_id is not None and ledger_id != expected_ledger_id):
        raise ValueError("Request ledger identity mismatch")
    expected = (policy["policy_id"], policy["policy_version"], digest(policy))
    if (request["policy_id"], request["policy_version"], request["policy_hash"]) != expected:
        raise ValueError("Request policy does not match the pinned policy")
    record = request["model_record"]
    if digest(record) != request["record_hash"]:
        raise ValueError("Submitted model-record hash is invalid")
    artifact = unb64(request["artifact_b64"])
    if not 0 < len(artifact) <= 1_048_576 or digest(artifact) != record["artifact_hash"]:
        raise ValueError("Supplied artifact bytes do not match the model artifact digest")
    if set(record["evidence"]) != set(request["evidence_b64"]):
        raise ValueError("Evidence references and provided document identifiers differ")
    documents = {}
    for name, encoded in request["evidence_b64"].items():
        content = unb64(encoded)
        if not 0 < len(content) <= 65_536 or digest(content) != record["evidence"][name]["sha256"]:
            raise ValueError(f"Evidence digest mismatch: {name}")
        document = strict_json(content)
        if not isinstance(document, dict):
            raise ValueError("Evidence documents must be JSON objects in this profile")
        documents[name] = document
    return request, documents


def binding(request: dict) -> dict:
    return {
        "request_id": request["request_id"], "record_hash": request["record_hash"],
        "ledger_id": request["ledger_id"],
        "artifact_hash": request["model_record"]["artifact_hash"],
        "policy_id": request["policy_id"], "policy_version": request["policy_version"],
        "policy_hash": request["policy_hash"],
    }


def make_request(policy: dict, request_id: str, artifact: bytes, documents: dict, *, ledger_id: str, risk_class="high", intended_use="Synthetic credit-risk score demonstration", model_id="demo-credit-model", version="1.0.0") -> dict:
    encoded_docs = {name: canonical(value) for name, value in documents.items()}
    record = {
        "model_id": model_id, "version": version, "artifact_hash": digest(artifact),
        "intended_use": intended_use, "risk_class": risk_class,
        "evidence": {name: {"uri": f"urn:synthetic-evidence:{name}", "sha256": digest(value)} for name, value in encoded_docs.items()},
    }
    return {
        "request_id": request_id, "ledger_id": ledger_id, "policy_id": policy["policy_id"], "policy_version": policy["policy_version"],
        "policy_hash": digest(policy), "record_hash": digest(record), "model_record": record,
        "artifact_b64": b64(artifact), "evidence_b64": {name: b64(value) for name, value in encoded_docs.items()},
    }


def demo_request(policy: dict, request_id: str, ledger_id: str) -> dict:
    return make_request(policy, request_id, canonical({"format": "toy-frozen-linear-model", "weights_ppm": [200000, -350000, 425000], "bias_ppm": 50000}), sample_documents(), ledger_id=ledger_id)


def sample_documents() -> dict:
    return {
        "model_card": {"intended_use_documented": True},
        "legal_review": {"legal_basis_documented": True, "risk_management_documented": True},
        "dataset_statement": {"data_provenance_documented": True, "privacy_review_documented": True},
        "validation_report": {"accuracy_ppm": 920000, "robustness_test_documented": True},
        "responsible_ai_report": {"fairness_gap_ppm": 40000, "human_oversight_documented": True},
    }
