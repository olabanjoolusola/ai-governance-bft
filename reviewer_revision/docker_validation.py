"""Public-information deployment checks for the isolated Docker validation kit."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
import json
from pathlib import Path
import time

import httpx

from reviewer_revision.bootstrap import write_json
from reviewer_revision.checkpoints import verify_anchored_chain, verify_membership
from reviewer_revision.credentials import verify_credential
from reviewer_revision.crypto import b64, canonical, digest, strict_json, unb64
from reviewer_revision.ledger import GENESIS, verify_chain
from reviewer_revision.profiles import VALIDATORS, read_policy, read_trust
from reviewer_revision.requests import demo_request, make_request, sample_documents


PHASES = ("baseline", "optional-down", "mandatory-down", "two-down", "recovered", "restart", "offline")


class Checks:
    def __init__(self, output, phase):
        self.output, self.phase = output, phase
        self.path = output / "checks" / f"{phase}.json"
        self.rows = []

    def check(self, name, passed, observed):
        row = {"name": name, "passed": bool(passed), "observed": observed}
        self.rows.append(row)
        write_json(self.path, self.rows)
        print(f"{'PASS' if passed else 'FAIL'} {name}: {json.dumps(observed, ensure_ascii=False, default=str)}", flush=True)
        return bool(passed)

    def require(self, name, passed, observed):
        if not self.check(name, passed, observed):
            raise RuntimeError(f"Critical prerequisite failed: {name}")


class DeploymentChecks:
    def __init__(self, args):
        self.args = args
        self.output = args.output
        self.output.mkdir(parents=True, exist_ok=True)
        self.trust = read_trust(args.public / "trust.json")
        self.policy = read_policy(args.public / "mandatory-quorum.json")
        self.checks = Checks(self.output, args.phase)
        self.client = httpx.Client(timeout=35, trust_env=False)
        self.c = args.coordinator.rstrip("/")
        self.w = args.witness.rstrip("/")
        self.validator_urls = json.loads(args.validator_urls) if args.validator_urls else {name: f"http://{name}-validator:8000" for name in VALIDATORS}

    def close(self):
        self.client.close()

    def get(self, url):
        response = self.client.get(url)
        response.raise_for_status()
        return response.json()

    def export(self):
        return self.get(self.c + "/ledger")

    def request(self, name, *, documents=None, risk="high"):
        if documents is None and risk == "high":
            return demo_request(self.policy, f"docker-validation-{name}", self.trust["ledger_id"])
        artifact = unb64(demo_request(self.policy, "template", self.trust["ledger_id"])["artifact_b64"])
        return make_request(self.policy, f"docker-validation-{name}", artifact, documents if documents is not None else sample_documents(), ledger_id=self.trust["ledger_id"], risk_class=risk)

    def identities(self):
        health = self.get(self.c + "/health")
        witness = self.get(self.w + "/health")
        validators = {name: self.get(url + "/health") for name, url in self.validator_urls.items()}
        correct = (health["status"] == witness["status"] == "healthy" and health["ledger_id"] == witness["ledger_id"] == self.trust["ledger_id"] and health["profile"] == "mandatory-quorum" and health["required_quorum"] == 3 and set(health["mandatory_validators"]) == {"federal", "state"} and health["issuer"] == self.trust["issuer"]["key_id"] and witness["witness"] == self.trust["witness"]["key_id"] and set(validators) == set(VALIDATORS) and all(value["status"] == "healthy" and value["validator_id"] == name and value["key_id"] == self.trust["validators"][name]["key_id"] for name, value in validators.items()))
        value = {"ledger_id": health["ledger_id"], "profile": health["profile"], "required_quorum": health["required_quorum"], "mandatory_validators": health["mandatory_validators"], "issuer": health["issuer"], "witness": witness["witness"], "validators": {name: value["key_id"] for name, value in validators.items()}}
        self.checks.require("All six live service identities and policy match the pinned configuration", correct, value)
        return value

    def post_request(self, request):
        start = time.perf_counter()
        response = self.client.post(self.c + "/governance/submit", content=canonical(request), headers={"Content-Type": "application/json"})
        elapsed = (time.perf_counter() - start) * 1000
        return response.status_code, response.json(), elapsed

    def submit(self, name, request, expected_status, expected_approvals, expected_rejections, expected_missing):
        before = self.export()["block_count"]
        code, result, elapsed = self.post_request(request)
        after = self.export()["block_count"]
        expected_commit = expected_status == "approved"
        actual = result.get("assessment", {})
        summary = {"http_status": code, "status": result.get("status"), "committed": result.get("committed"), "approvals": actual.get("approvals"), "rejections": actual.get("rejections"), "missing": actual.get("missing"), "reason": actual.get("reason"), "block_delta": after - before, "client_latency_ms": round(elapsed, 3), "validator_results": result.get("validator_results", [])}
        if code != 200:
            summary["error"] = result
        write_json(self.output / "submissions" / f"{name}.json", {"request": request, "response": result, "summary": summary})
        good = (code == 200 and result.get("status") == expected_status and result.get("committed") is expected_commit and set(actual.get("approvals", [])) == set(expected_approvals) and set(actual.get("rejections", [])) == set(expected_rejections) and set(actual.get("missing", [])) == set(expected_missing) and after - before == int(expected_commit) and bool(result.get("credential")) == expected_commit and bool(result.get("block")) == expected_commit)
        self.checks.check(name, good, summary)
        if expected_commit and result.get("credential"):
            check = verify_credential(result["credential"], self.trust, self.policy, original_request=request)
            self.checks.check(f"{name}: public-only credential and original evidence verification", check["valid"] and check["endorsements_valid"] and check["artifact_checked"] and check["evidence_content_checked"], check)
        return result

    def refused(self, name, request, expected_code):
        before = self.get(self.c + "/health")
        code, result, _ = self.post_request(request)
        after = self.get(self.c + "/health")
        self.checks.check(name, code == expected_code and before["blocks"] == after["blocks"] and before["requests"] == after["requests"], {"http_status": code, "expected_status": expected_code, "ledger_unchanged": before["blocks"] == after["blocks"], "registry_unchanged": before["requests"] == after["requests"], "response": result})

    def anchor(self, label):
        export = self.export()
        response = self.client.post(self.w + "/checkpoints", json={"blocks": export["blocks"], "credentials": export["credentials"]})
        response.raise_for_status()
        checkpoint = response.json()
        check = verify_anchored_chain(export["blocks"], checkpoint, self.trust, require_latest=True)
        self.checks.require(f"{label}: independently verified signed ledger head", check["valid"] and check["checkpoint_valid"] and check["anchored_block_count"] == export["block_count"], check)
        for name, value in (("ledger", export), ("checkpoint", checkpoint)):
            write_json(self.output / f"{label}_{name}.json", value)
        return export, checkpoint

    def baseline(self):
        identity = self.identities()
        write_json(self.output / "public_trust.json", self.trust)
        write_json(self.output / "policy.json", self.policy)
        write_json(self.output / "initial_identities.json", identity)
        health = self.get(self.c + "/health")
        self.checks.require("Fresh isolated ledger", health["blocks"] == health["credentials"] == health["requests"] == 0, {k: health[k] for k in ("blocks", "credentials", "requests")})
        positive = self.request("baseline")
        result = self.submit("baseline", positive, "approved", VALIDATORS, (), ())
        self.checks.require("Initial portable credential exists", bool(result.get("credential")), {"committed": result.get("committed")})
        self.refused("Replay of committed request", positive, 409)
        artifact_bad = self.request("artifact-tamper")
        artifact_bad["artifact_b64"] = b64(b"substituted model bytes")
        self.refused("Substituted artifact bytes", artifact_bad, 400)
        evidence_bad = self.request("evidence-tamper")
        evidence_bad["evidence_b64"]["legal_review"] = b64(canonical({"legal_basis_documented": False}))
        self.refused("Substituted evidence bytes", evidence_bad, 400)
        record_bad = self.request("metadata-tamper")
        record_bad["model_record"]["intended_use"] = "changed without rehashing"
        self.refused("Tampered model record", record_bad, 400)
        docs = sample_documents()
        docs["legal_review"]["legal_basis_documented"] = False
        self.submit("Federal rejection despite three approvals", self.request("federal-reject", documents=docs), "rejected", ("state", "industry", "responsible-ai"), ("federal",), ())
        self.submit("Prohibited risk class", self.request("prohibited", risk="prohibited"), "rejected", (), VALIDATORS, ())
        docs = sample_documents()
        docs["validation_report"]["accuracy_ppm"] = 47000
        self.submit("Optional industry rejection (expected policy limitation)", self.request("optional-reject", documents=docs), "approved", ("federal", "state", "responsible-ai"), ("industry",), ())
        changed = deepcopy(result["credential"])
        changed["credentialSubject"]["modelRecord"]["intended_use"] = "modified credential"
        check = verify_credential(changed, self.trust, self.policy, original_request=positive)
        self.checks.check("Altered credential rejected offline", not check["valid"], check)
        export, checkpoint = self.anchor("baseline")
        rewritten = deepcopy(export["blocks"])
        previous = GENESIS
        for block in rewritten:
            block["previous_hash"] = previous
            block["committed_at"] = "2020-01-01T00:00:00Z"
            block["block_hash"] = digest({key: value for key, value in block.items() if key != "block_hash"})
            previous = block["block_hash"]
        structural = verify_chain(rewritten, self.trust["ledger_id"])
        anchored = verify_anchored_chain(rewritten, checkpoint, self.trust)
        response = self.client.post(self.w + "/checkpoints", json={"blocks": rewritten, "credentials": export["credentials"]})
        self.checks.check("Rehashed history structurally valid but rejected by retained checkpoint", structural["valid"] and not anchored["valid"] and response.status_code == 409, {"structural_valid": structural["valid"], "anchored_valid": anchored["valid"], "witness_http_status": response.status_code})
        self.checks.check("Truncated anchored history is detected", not verify_anchored_chain(export["blocks"][:-1], checkpoint, self.trust)["valid"], {"retained_height": checkpoint["height"]})
        write_json(self.output / "rewritten_ledger_copy.json", rewritten)

    def outage(self, phase):
        if phase == "optional-down":
            self.submit("One optional reviewer unavailable", self.request(phase), "approved", ("federal", "state", "responsible-ai"), (), ("industry",))
        elif phase == "mandatory-down":
            self.submit("Mandatory federal reviewer unavailable", self.request(phase), "pending", ("state", "industry", "responsible-ai"), (), ("federal",))
        else:
            self.submit("Two mandatory reviewers unavailable", self.request(phase), "pending", ("industry", "responsible-ai"), (), ("federal", "state"))

    def recovered(self):
        self.identities()
        self.submit("Restored reviewers approve", self.request("recovered"), "approved", VALIDATORS, (), ())
        before = self.export()["block_count"]
        requests = [self.request(f"concurrent-{i:02d}") for i in range(20)]
        with ThreadPoolExecutor(max_workers=5) as pool:
            responses = list(pool.map(self.post_request, requests))
        checks = []
        for index, (request, (code, response, elapsed)) in enumerate(zip(requests, responses)):
            valid = bool(response.get("credential")) and verify_credential(response["credential"], self.trust, self.policy, original_request=request)["valid"]
            row = {"request_id": request["request_id"], "http_status": code, "committed": response.get("committed"), "credential_valid": bool(valid), "client_latency_ms": round(elapsed, 3)}
            checks.append(row)
            write_json(self.output / "submissions" / f"concurrent-{index:02d}.json", {"request": request, "response": response, "summary": row})
        export = self.export()
        chain = verify_chain(export["blocks"], self.trust["ledger_id"])
        count = sum(row["http_status"] == 200 and row["committed"] is True and row["credential_valid"] for row in checks)
        write_json(self.output / "concurrency_observations.json", checks)
        self.checks.check("20 submissions with 5 concurrent clients", count == 20 and export["block_count"] == before + 20 and chain["valid"], {"valid_commits": count, "requests": 20, "block_delta": export["block_count"] - before, "chain_valid": chain["valid"], "mean_client_latency_ms": round(sum(row["client_latency_ms"] for row in checks) / len(checks), 3)})
        self.anchor("before_restart")

    def restart(self):
        original = strict_json((self.output / "initial_identities.json").read_bytes())
        identity = self.identities()
        before = strict_json((self.output / "before_restart_ledger.json").read_bytes())
        expected_head = strict_json((self.output / "before_restart_checkpoint.json").read_bytes())
        current = self.export()
        head = self.get(self.w + "/checkpoints/latest")
        self.checks.check("All six pinned signing identities persisted across restart", identity == original, {"persisted": identity == original})
        self.checks.check("Ledger, credential records, and signed witness head persisted", current == before and head == expected_head, {"block_count": current["block_count"], "ledger_unchanged": current == before, "checkpoint_unchanged": head == expected_head})
        self.refused("Committed request still rejected as replay after restart", self.request("baseline"), 409)
        self.refused("Pending request still rejected as replay after restart", self.request("mandatory-down"), 409)
        self.submit("New request after restart", self.request("after-restart"), "approved", VALIDATORS, (), ())
        export, checkpoint = self.anchor("final")
        self.checks.check("New checkpoint extends the retained prefix", checkpoint["height"] > expected_head["height"] and export["blocks"][expected_head["height"]]["block_hash"] == expected_head["block_hash"], {"previous_height": expected_head["height"], "final_height": checkpoint["height"]})

    def offline(self):
        export = strict_json((self.output / "final_ledger.json").read_bytes())
        checkpoint = strict_json((self.output / "final_checkpoint.json").read_bytes())
        chain = verify_anchored_chain(export["blocks"], checkpoint, self.trust, require_latest=True)
        submissions = {}
        for path in sorted((self.output / "submissions").glob("*.json")):
            # The saved observation contains floating-point timing data; only
            # the embedded signed request and credential use strict JCS.
            row = json.loads(path.read_bytes())
            if row["response"].get("committed"):
                submissions[row["request"]["request_id"]] = row
        valid = 0
        errors = []
        checks = []
        for block, credential in zip(export["blocks"], export["credentials"]):
            submission = submissions.get(block["request_id"])
            if submission is None or submission["response"]["credential"] != credential:
                errors.append(f"Missing or different original credential: {block['request_id']}")
                continue
            check = verify_membership(credential, export["blocks"], checkpoint, self.trust, self.policy, original_request=submission["request"])
            checks.append(check)
            if check["valid"] and check["endorsements_valid"] and check["artifact_checked"] and check["evidence_content_checked"] and check["anchored_membership_valid"]:
                valid += 1
            else:
                errors.extend(check["errors"])
        write_json(self.output / "offline_credential_checks.json", checks)
        self.checks.check("All ledger credentials verified using only public information in the offline client", chain["valid"] and not errors and valid == export["block_count"] == len(export["blocks"]) == len(export["credentials"]) == len(submissions) == 25, {"valid_credentials": valid, "block_count": export["block_count"], "public_submissions": len(submissions), "anchored_chain_valid": chain["valid"], "errors": errors, "expected_commits": 25})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=PHASES)
    parser.add_argument("--public", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--coordinator", default="http://coordinator:8000")
    parser.add_argument("--witness", default="http://witness:8000")
    parser.add_argument("--validator-urls", help="JSON mapping, for the separate local-process validation only")
    args = parser.parse_args()
    runner = DeploymentChecks(args)
    try:
        if args.phase in ("optional-down", "mandatory-down", "two-down"):
            runner.outage(args.phase)
        else:
            getattr(runner, args.phase)()
    except Exception as exc:
        runner.checks.check("Phase execution", False, {"exception": type(exc).__name__, "message": str(exc)})
    finally:
        runner.close()
    failures = [row["name"] for row in runner.checks.rows if not row["passed"]]
    print(f"PHASE {args.phase}: {len(runner.checks.rows) - len(failures)}/{len(runner.checks.rows)} checks passed", flush=True)
    return int(bool(failures))


if __name__ == "__main__":
    raise SystemExit(main())
