import asyncio
import json
import os
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

import httpx
import uvicorn
from fastapi import FastAPI, HTTPException

from shared.credentials import (
    credential_file_path,
    did_key,
    issue_governance_credential,
    save_credential,
    verify_governance_credential,
    verification_method,
)
from shared.crypto import (
    load_or_create_private_key,
    public_key_base64,
    sha256_hex,
    verify_signature,
)
from shared.models import (
    CredentialVerificationRequest,
    GovernanceRequest,
)
from shared.replay import ReplayRegistry


VALIDATOR_URLS = [
    url.strip()
    for url in os.getenv(
        "VALIDATOR_URLS",
        (
            "http://federal-validator:8000,"
            "http://state-validator:8000,"
            "http://industry-validator:8000,"
            "http://responsible-ai-validator:8000"
        ),
    ).split(",")
    if url.strip()
]

COMMIT_QUORUM = int(
    os.getenv("COMMIT_QUORUM", "3")
)

LEDGER_PATH = Path(
    os.getenv(
        "LEDGER_PATH",
        "/app/data/ledger.jsonl",
    )
)

REPLAY_PATH = os.getenv(
    "REPLAY_PATH",
    "/app/data/seen_requests.txt",
)

TRUSTED_VALIDATORS_PATH = Path(
    os.getenv(
        "TRUSTED_VALIDATORS_PATH",
        "/app/config/trusted_validators.json",
    )
)

CREDENTIALS_PATH = Path(
    os.getenv(
        "CREDENTIALS_PATH",
        "/app/data/credentials",
    )
)

ISSUER_PRIVATE_KEY_PATH = os.getenv(
    "ISSUER_PRIVATE_KEY_PATH",
    "/app/data/credential_issuer_private_key.pem",
)

ledger_lock = threading.Lock()
replay_registry = ReplayRegistry(REPLAY_PATH)


if not TRUSTED_VALIDATORS_PATH.exists():
    raise RuntimeError(
        "Trusted-validator registry is missing: "
        f"{TRUSTED_VALIDATORS_PATH}"
    )

TRUSTED_VALIDATORS = json.loads(
    TRUSTED_VALIDATORS_PATH.read_text(
        encoding="utf-8"
    )
)

if set(TRUSTED_VALIDATORS) != set(VALIDATOR_URLS):
    raise RuntimeError(
        "Configured validator URLs do not match "
        "the trusted-validator registry"
    )

issuer_private_key = load_or_create_private_key(
    ISSUER_PRIVATE_KEY_PATH
)
issuer_public_key = issuer_private_key.public_key()
issuer_did = did_key(issuer_private_key)


app = FastAPI(
    title="AI Governance BFT Coordinator",
    version="2.0.0",
)


@app.get("/health")
def health():
    return {
        "status": "healthy",
        "service": "governance-coordinator",
        "validator_count": len(VALIDATOR_URLS),
        "trusted_validator_count": len(
            TRUSTED_VALIDATORS
        ),
        "commit_quorum": COMMIT_QUORUM,
        "registered_request_count": (
            replay_registry.count()
        ),
        "credential_count": (
            len(list(CREDENTIALS_PATH.glob("*.json")))
            if CREDENTIALS_PATH.exists()
            else 0
        ),
        "credential_issuer": issuer_did,
        "timestamp": datetime.now(
            timezone.utc
        ).isoformat(),
    }


async def query_validator(
    client: httpx.AsyncClient,
    validator_url: str,
    request: GovernanceRequest,
):
    start = time.perf_counter()

    try:
        trusted_validator = TRUSTED_VALIDATORS.get(
            validator_url
        )

        if not trusted_validator:
            raise ValueError(
                "Validator is not in the trust registry"
            )

        vote_response = await client.post(
            f"{validator_url}/review",
            json=request.model_dump(),
        )

        vote_response.raise_for_status()
        vote = vote_response.json()

        if (
            vote["validator_id"]
            != trusted_validator["validator_id"]
        ):
            raise ValueError(
                "Validator identity mismatch"
            )

        if (
            vote["authority"]
            != trusted_validator["authority"]
        ):
            raise ValueError(
                "Validator authority mismatch"
            )

        if (
            vote["public_key"]
            != trusted_validator["public_key"]
        ):
            raise ValueError(
                "Validator public key does not "
                "match the pinned key"
            )

        unsigned_vote = {
            key: value
            for key, value in vote.items()
            if key != "signature"
        }

        signature_valid = verify_signature(
            trusted_validator["public_key"],
            unsigned_vote,
            vote["signature"],
        )

        if not signature_valid:
            raise ValueError(
                "Invalid validator signature"
            )

        if vote["request_id"] != request.request_id:
            raise ValueError(
                "Request identifier mismatch"
            )

        if vote["record_hash"] != request.record_hash:
            raise ValueError(
                "Record hash mismatch"
            )

        if vote["policy_id"] != request.policy_id:
            raise ValueError(
                "Policy identifier mismatch"
            )

        if (
            vote["policy_version"]
            != request.policy_version
        ):
            raise ValueError(
                "Policy version mismatch"
            )

        return {
            "reachable": True,
            "signature_valid": True,
            "validator_url": validator_url,
            "latency_ms": (
                time.perf_counter() - start
            )
            * 1000,
            "vote": vote,
        }

    except Exception as exc:
        return {
            "reachable": False,
            "signature_valid": False,
            "validator_url": validator_url,
            "latency_ms": (
                time.perf_counter() - start
            )
            * 1000,
            "error": str(exc),
        }


def load_ledger_blocks():
    if not LEDGER_PATH.exists():
        return []

    return [
        json.loads(line)
        for line in LEDGER_PATH.read_text(
            encoding="utf-8"
        ).splitlines()
        if line.strip()
    ]


def commit_ledger_and_credential(
    request: GovernanceRequest,
    approved_votes: list,
):
    LEDGER_PATH.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    with ledger_lock:
        existing_blocks = load_ledger_blocks()

        if existing_blocks:
            previous_hash = existing_blocks[-1][
                "block_hash"
            ]
        else:
            previous_hash = "0" * 64

        credential = issue_governance_credential(
            private_key=issuer_private_key,
            request=request,
            approved_votes=approved_votes,
            required_quorum=COMMIT_QUORUM,
            ledger_height=len(existing_blocks),
            previous_hash=previous_hash,
        )
        credential_hash = sha256_hex(credential)

        block = {
            "height": len(existing_blocks),
            "previous_hash": previous_hash,
            "request_id": request.request_id,
            "record_hash": request.record_hash,
            "model_id": (
                request.model_record.model_id
            ),
            "model_version": (
                request.model_record.version
            ),
            "policy_id": request.policy_id,
            "policy_version": (
                request.policy_version
            ),
            "decision": "approved",
            "approval_count": len(
                approved_votes
            ),
            "validator_ids": sorted(
                vote["validator_id"]
                for vote in approved_votes
            ),
            "committed_at": datetime.now(
                timezone.utc
            ).isoformat(),
            "credential_id": credential["id"],
            "credential_hash": credential_hash,
            "credential_issuer": credential["issuer"],
        }

        block["block_hash"] = sha256_hex(block)

        credential_path = save_credential(
            CREDENTIALS_PATH,
            credential,
        )

        try:
            with LEDGER_PATH.open(
                "a",
                encoding="utf-8",
            ) as ledger_file:
                ledger_file.write(
                    json.dumps(
                        block,
                        sort_keys=True,
                    )
                    + "\n"
                )
        except Exception:
            credential_path.unlink(missing_ok=True)
            raise

    return block, credential


@app.post("/governance/submit")
async def submit_governance_request(
    request: GovernanceRequest,
):
    start = time.perf_counter()

    calculated_hash = sha256_hex(
        request.model_record.model_dump()
    )

    if calculated_hash != request.record_hash:
        raise HTTPException(
            status_code=400,
            detail=(
                "Submitted model-record hash "
                "is invalid"
            ),
        )

    if not replay_registry.reserve(
        request.request_id
    ):
        raise HTTPException(
            status_code=409,
            detail=(
                "Request identifier has already "
                "been used"
            ),
        )

    timeout = httpx.Timeout(10.0)

    async with httpx.AsyncClient(
        timeout=timeout
    ) as client:
        results = await asyncio.gather(
            *[
                query_validator(
                    client,
                    validator_url,
                    request,
                )
                for validator_url in VALIDATOR_URLS
            ]
        )

    valid_votes = [
        result["vote"]
        for result in results
        if result.get("signature_valid")
    ]

    unique_validators = {
        vote["validator_id"]
        for vote in valid_votes
    }

    if len(unique_validators) != len(valid_votes):
        raise HTTPException(
            status_code=400,
            detail=(
                "Duplicate validator votes "
                "were detected"
            ),
        )

    approved_votes = [
        vote
        for vote in valid_votes
        if vote["decision"] == "approve"
    ]

    rejected_votes = [
        vote
        for vote in valid_votes
        if vote["decision"] == "reject"
    ]

    committed = (
        len(approved_votes)
        >= COMMIT_QUORUM
    )

    block = None
    credential = None

    if committed:
        block, credential = commit_ledger_and_credential(
            request,
            approved_votes,
        )

    return {
        "request_id": request.request_id,
        "committed": committed,
        "required_quorum": COMMIT_QUORUM,
        "valid_votes": len(valid_votes),
        "approvals": len(approved_votes),
        "rejections": len(rejected_votes),
        "unreachable_validators": sum(
            not result.get(
                "reachable",
                False,
            )
            for result in results
        ),
        "total_latency_ms": (
            time.perf_counter() - start
        )
        * 1000,
        "validator_results": results,
        "ledger_block": block,
        "verifiable_credential": credential,
    }


@app.get("/credentials/issuer")
def read_credential_issuer():
    return {
        "id": issuer_did,
        "verification_method": verification_method(
            issuer_did
        ),
        "public_key": public_key_base64(
            issuer_private_key
        ),
        "cryptosuite": "eddsa-jcs-2022",
    }


@app.get("/credentials/{credential_id}")
def read_credential(credential_id: str):
    path = credential_file_path(
        CREDENTIALS_PATH,
        credential_id,
    )
    if not path.exists():
        raise HTTPException(
            status_code=404,
            detail="Credential was not found",
        )

    credential = json.loads(
        path.read_text(encoding="utf-8")
    )
    if credential.get("id") != credential_id:
        raise HTTPException(
            status_code=500,
            detail="Stored credential identifier mismatch",
        )
    return credential


@app.post("/credentials/verify")
def verify_credential(
    request: CredentialVerificationRequest,
):
    result = verify_governance_credential(
        credential=request.credential,
        expected_issuer=issuer_did,
        public_key=issuer_public_key,
        expected_record_hash=(
            request.expected_record_hash
        ),
    )
    result["credential_hash"] = sha256_hex(
        request.credential
    )
    return result


@app.get("/ledger")
def read_ledger():
    blocks = load_ledger_blocks()

    return {
        "block_count": len(blocks),
        "blocks": blocks,
    }


if __name__ == "__main__":
    uvicorn.run(
        "coordinator.app:app",
        host="0.0.0.0",
        port=8080,
    )
