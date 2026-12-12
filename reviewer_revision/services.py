"""HTTP services for the revision: validator, coordinator, separate witness.

Intended for isolated research deployments. Credentials are verified against
locally provisioned public trust rather than fetched keys. Public production
API authentication, rate limiting, TLS, and operational access control are
out of scope. No endpoint accepts a private key from a client.
"""

import asyncio
from contextlib import asynccontextmanager
import os
from pathlib import Path

import httpx
from fastapi import FastAPI, HTTPException, Request
from starlette.concurrency import run_in_threadpool

from reviewer_revision.checkpoints import WitnessStore
from reviewer_revision.crypto import canonical, digest, did_for_key, load_key, strict_json
from reviewer_revision.credentials import verify_credential
from reviewer_revision.ledger import CoordinatorStore
from reviewer_revision.profiles import VALIDATORS, PROFILES, evaluate_rules, read_policy, read_trust, make_policy
from reviewer_revision.requests import binding, parse_request
from reviewer_revision.votes import VoteStore, assess_votes, authenticate_vote


async def read_object(request: Request, maximum=3_000_000):
    data = await request.body()
    if len(data) > maximum:
        raise HTTPException(413, "Request exceeds the research profile size limit")
    try:
        value = strict_json(data)
        if not isinstance(value, dict):
            raise ValueError("Expected a JSON object")
        return value
    except (ValueError, TypeError, UnicodeError) as exc:
        raise HTTPException(400, str(exc)) from exc


def validator_app(identifier, trust, key, store_path, *, enforce_ledger=True):
    if identifier not in VALIDATORS or did_for_key(key) != trust["validators"][identifier]["key_id"]:
        raise ValueError("Validator identity/key configuration mismatch")
    store = VoteStore(store_path)
    policies = {digest(policy): policy for policy in (make_policy(profile) for profile in PROFILES if profile != "issuer-only")}
    app = FastAPI(title=f"{identifier} simulated AI governance reviewer")

    @app.get("/health")
    def health():
        return {"status": "healthy", "validator_id": identifier, "key_id": trust["validators"][identifier]["key_id"]}

    @app.post("/review")
    async def review(http_request: Request):
        raw = await read_object(http_request)
        try:
            policy = policies[raw["policy_hash"]]
            request, documents = parse_request(raw, policy, trust["ledger_id"] if enforce_ledger else None)
            if trust["validators"][identifier]["key_id"] in trust["revoked_key_ids"]:
                raise ValueError("Validator key is revoked")
        except (ValueError, TypeError, KeyError) as exc:
            raise HTTPException(400, str(exc)) from exc
        try:
            return await run_in_threadpool(store.review, identifier, key, request, documents, policy, trust)
        except ValueError as exc:
            raise HTTPException(409, str(exc)) from exc

    return app


def coordinator_app(trust, policy, key, store_path, validator_urls, timeout_seconds=2.0):
    if did_for_key(key) != trust["issuer"]["key_id"] or trust["issuer"]["key_id"] in trust["revoked_key_ids"]:
        raise ValueError("Coordinator issuer is unpinned or revoked")
    if policy["profile"] != "issuer-only" and set(validator_urls) != set(trust["validators"]):
        raise ValueError("Validator routes do not match the pinned registry")
    if timeout_seconds <= 0:
        raise ValueError("Timeout must be positive")
    store = CoordinatorStore(store_path, trust, policy)

    @asynccontextmanager
    async def lifespan(app):
        async with httpx.AsyncClient(timeout=httpx.Timeout(timeout_seconds), limits=httpx.Limits(max_connections=128, max_keepalive_connections=64), trust_env=False) as client:
            app.state.validator_client = client
            yield

    app = FastAPI(title="Authenticated AI governance coordinator (revision)", lifespan=lifespan)

    async def collect(identifier, url, request):
        try:
            response = await app.state.validator_client.post(url + "/review", content=canonical(request), headers={"Content-Type": "application/json"})
            response.raise_for_status()
            vote = strict_json(response.content)
            actual = authenticate_vote(vote, binding(request), policy, trust)
            if actual != identifier:
                raise ValueError("Response is signed by the wrong validator route")
            return {"validator_id": identifier, "status": "authenticated", "vote": vote}
        except httpx.TimeoutException:
            return {"validator_id": identifier, "status": "timeout"}
        except httpx.HTTPStatusError as exc:
            return {"validator_id": identifier, "status": "http_error", "http_status": exc.response.status_code}
        except httpx.RequestError:
            return {"validator_id": identifier, "status": "unreachable"}
        except (ValueError, TypeError, KeyError, UnicodeError) as exc:
            return {"validator_id": identifier, "status": "invalid_vote", "error": str(exc)}

    @app.get("/health")
    def health():
        return {"status": "healthy", "ledger_id": trust["ledger_id"], "profile": policy["profile"], "required_quorum": policy["required_quorum"], "issuer": trust["issuer"]["key_id"], "mandatory_validators": policy["mandatory_validators"], **store.counts()}

    @app.post("/governance/submit")
    async def submit(http_request: Request):
        raw = await read_object(http_request)
        try:
            request, documents = parse_request(raw, policy, trust["ledger_id"])
        except (ValueError, KeyError, TypeError) as exc:
            raise HTTPException(400, str(exc)) from exc
        if not await run_in_threadpool(store.reserve, request):
            raise HTTPException(409, "Request identifier already reserved; inspect the original request status")
        if policy["profile"] == "issuer-only":
            rules = {identifier: evaluate_rules(policy, identifier, request["model_record"], documents) for identifier in VALIDATORS}
            approved = all(row["passed"] for rows in rules.values() for row in rows)
            assessment = {"status": "approved" if approved else "rejected", "reason": "issuer_only_rule_evaluation", "approvals": [], "rejections": [], "accepted_votes": [], "missing": [], "missing_mandatory": [], "equivocators": [], "invalid": [], "duplicates": 0, "issuer_rule_results": rules}
            collected = []
        else:
            collected = await asyncio.gather(*(collect(identifier, url, request) for identifier, url in validator_urls.items()))
            assessment = assess_votes([row["vote"] for row in collected if row["status"] == "authenticated"], binding(request), policy, trust)
        compact = {name: value for name, value in assessment.items() if name not in ("accepted_votes", "issuer_rule_results")}
        summary = {"request_id": request["request_id"], "profile": policy["profile"], "assessment": compact, "validator_results": [{k: v for k, v in row.items() if k != "vote"} for row in collected]}
        return await run_in_threadpool(store.finalize, request, key, assessment, summary)

    @app.get("/governance/requests/{request_id}")
    def request_status(request_id: str):
        result = store.lookup(request_id)
        if result is None:
            raise HTTPException(404, "Request not found")
        return result

    @app.get("/ledger")
    def ledger():
        blocks, credentials = store.export()
        return {"block_count": len(blocks), "blocks": blocks, "credentials": credentials}

    @app.post("/credentials/verify")
    async def check(http_request: Request):
        raw = await read_object(http_request)
        if "credential" not in raw:
            raise HTTPException(400, "Credential is required")
        return await run_in_threadpool(verify_credential, raw["credential"], trust, policy, expected_record_hash=raw.get("expected_record_hash"), expected_request_id=raw.get("expected_request_id"), original_request=raw.get("original_request"), allow_issuer_only=policy["profile"] == "issuer-only")

    return app


def witness_app(trust, policy, key, store_path):
    store = WitnessStore(store_path, key, trust, policy)
    app = FastAPI(title="Separate audit checkpoint witness (revision)")

    @app.get("/health")
    def health():
        return {"status": "healthy", "ledger_id": trust["ledger_id"], "witness": trust["witness"]["key_id"]}

    @app.get("/checkpoints/latest")
    def latest():
        checkpoint = store.latest()
        if checkpoint is None:
            raise HTTPException(404, "No checkpoint published")
        return checkpoint

    @app.post("/checkpoints")
    async def publish(http_request: Request):
        raw = await read_object(http_request, maximum=30_000_000)
        try:
            return await run_in_threadpool(store.anchor, raw["blocks"], raw["credentials"])
        except (ValueError, KeyError, TypeError) as exc:
            raise HTTPException(409, str(exc)) from exc

    return app


def make_app():
    role = os.environ["REVISION_ROLE"]
    trust = read_trust(Path(os.environ["REVISION_TRUST_PATH"]))
    key = load_key(Path(os.environ["REVISION_KEY_PATH"]))
    database = Path(os.environ["REVISION_DB_PATH"])
    if role == "validator":
        return validator_app(os.environ["REVISION_VALIDATOR_ID"], trust, key, database, enforce_ledger=os.environ.get("REVISION_MULTI_LEDGER_LAB", "0") != "1")
    if role == "coordinator":
        policy = read_policy(Path(os.environ["REVISION_POLICY_PATH"]))
        urls = strict_json(os.environ.get("REVISION_VALIDATOR_URLS", "{}"))
        return coordinator_app(trust, policy, key, database, urls, float(os.environ.get("REVISION_TIMEOUT_SECONDS", "2")))
    if role == "witness":
        return witness_app(trust, read_policy(Path(os.environ["REVISION_POLICY_PATH"])), key, database)
    raise ValueError("Unknown revision service role")
