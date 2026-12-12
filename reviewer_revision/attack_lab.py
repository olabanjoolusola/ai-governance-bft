"""Controlled adversarial reviewer using only generated laboratory keys.

Used by the local-process experiment harness, never by the normal Compose
services. It simulates distinct fault cases on our own synthetic submissions.
"""

import os
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI, HTTPException, Request

from reviewer_revision.crypto import digest, load_key, sign
from reviewer_revision.profiles import read_policy, read_trust, required_rule_ids
from reviewer_revision.requests import binding, parse_request
from reviewer_revision.services import read_object
from reviewer_revision.votes import make_vote


def make_app():
    identifier = os.environ["REVISION_VALIDATOR_ID"]
    mode = os.environ["REVISION_ATTACK_MODE"]
    trust = read_trust(Path(os.environ["REVISION_TRUST_PATH"]))
    policy = read_policy(Path(os.environ["REVISION_POLICY_PATH"]))
    key = load_key(Path(os.environ["REVISION_KEY_PATH"]))
    unpinned_key = Ed25519PrivateKey.generate()
    app = FastAPI(title="Isolated synthetic attack simulator")

    @app.get("/health")
    def health():
        return {"status": "healthy", "laboratory_fault": mode, "validator_id": identifier}

    @app.post("/review")
    async def attack(http: Request):
        try:
            request, _ = parse_request(await read_object(http), policy, trust["ledger_id"])
            payload = binding(request)
            if mode == "wrong-record":
                payload["record_hash"] = digest(b"synthetic-altered-record")
            rules = [{"rule_id": name, "passed": True} for name in required_rule_ids(policy, identifier)]
            vote = make_vote(identifier, key, payload, rules, trust)
            if mode == "wrong-key":
                vote["signature"] = sign(unpinned_key, {name: value for name, value in vote.items() if name != "signature"})
            return vote
        except (ValueError, TypeError, KeyError) as exc:
            raise HTTPException(400, str(exc)) from exc

    return app
