import os
from datetime import datetime, timezone

import uvicorn
from fastapi import FastAPI, HTTPException

from shared.crypto import (
    load_or_create_private_key,
    public_key_base64,
    sha256_hex,
    sign_payload,
)
from shared.models import GovernanceRequest, ValidatorVote


VALIDATOR_ID = os.getenv("VALIDATOR_ID", "validator")
AUTHORITY = os.getenv("AUTHORITY", "Governance Authority")
POLICY_SCOPE = os.getenv("POLICY_SCOPE", "general-governance")
PRIVATE_KEY_PATH = os.getenv(
    "PRIVATE_KEY_PATH",
    "/app/data/private_key.pem",
)

REQUIRED_EVIDENCE = {
    "model_card",
    "validation_report",
    "dataset_statement",
}

private_key = load_or_create_private_key(PRIVATE_KEY_PATH)
public_key = public_key_base64(private_key)

app = FastAPI(
    title=f"{AUTHORITY} Validator",
    version="1.0.0",
)


@app.get("/health")
def health():
    return {
        "status": "healthy",
        "validator_id": VALIDATOR_ID,
        "authority": AUTHORITY,
        "policy_scope": POLICY_SCOPE,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


@app.get("/public-key")
def get_public_key():
    return {
        "validator_id": VALIDATOR_ID,
        "public_key": public_key,
    }


def evaluate_request(request: GovernanceRequest):
    supplied_hash = request.record_hash
    calculated_hash = sha256_hex(
        request.model_record.model_dump()
    )

    if supplied_hash != calculated_hash:
        return "reject", "Model-record hash mismatch"

    evidence_names = set(request.model_record.evidence.keys())
    missing_evidence = REQUIRED_EVIDENCE - evidence_names

    if missing_evidence:
        missing = ", ".join(sorted(missing_evidence))
        return "reject", f"Missing required evidence: {missing}"

    if request.model_record.risk_class == "prohibited":
        return "reject", "Prohibited-risk models cannot be approved"

    return "approve", "Required metadata and evidence are present"


@app.post("/review", response_model=ValidatorVote)
def review(request: GovernanceRequest):
    try:
        decision, reason = evaluate_request(request)

        unsigned_vote = {
            "validator_id": VALIDATOR_ID,
            "authority": AUTHORITY,
            "policy_scope": POLICY_SCOPE,
            "request_id": request.request_id,
            "record_hash": request.record_hash,
            "policy_id": request.policy_id,
            "policy_version": request.policy_version,
            "decision": decision,
            "reason": reason,
            "public_key": public_key,
        }

        signature = sign_payload(private_key, unsigned_vote)

        return ValidatorVote(
            **unsigned_vote,
            signature=signature,
        )

    except Exception as exc:
        raise HTTPException(
            status_code=500,
            detail=f"Validator review failed: {exc}",
        ) from exc


if __name__ == "__main__":
    uvicorn.run(
        "validator.app:app",
        host="0.0.0.0",
        port=8000,
    )
