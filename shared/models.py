from typing import Any, Dict, Literal

from pydantic import BaseModel, Field


class EvidenceItem(BaseModel):
    uri: str
    sha256: str = Field(min_length=64, max_length=64)


class ModelRecord(BaseModel):
    model_id: str
    version: str
    artifact_hash: str = Field(min_length=64, max_length=64)
    intended_use: str
    risk_class: Literal["minimal", "limited", "high", "prohibited"]
    evidence: Dict[str, EvidenceItem]


class GovernanceRequest(BaseModel):
    request_id: str
    record_hash: str = Field(min_length=64, max_length=64)
    policy_id: str
    policy_version: str
    model_record: ModelRecord


class ValidatorVote(BaseModel):
    validator_id: str
    authority: str
    policy_scope: str
    request_id: str
    record_hash: str
    policy_id: str
    policy_version: str
    decision: Literal["approve", "reject"]
    reason: str
    public_key: str
    signature: str


class CommitRequest(BaseModel):
    request: GovernanceRequest
    votes: list[ValidatorVote]


class HealthResponse(BaseModel):
    status: str
    validator_id: str
    authority: str
    policy_scope: str


class CredentialVerificationRequest(BaseModel):
    credential: Dict[str, Any]
    expected_record_hash: str | None = Field(
        default=None,
        min_length=64,
        max_length=64,
    )
