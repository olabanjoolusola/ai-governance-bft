"""Actual local HTTP and cryptographic attack experiments on synthetic data."""

import argparse
from collections import Counter
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4
import json
import shutil
import subprocess
import time

import httpx

from reviewer_revision.bootstrap import write_json
from reviewer_revision.checkpoints import verify_anchored_chain, verify_membership
from reviewer_revision.credentials import add_issuer_proof, issue_credential, verify_credential
from reviewer_revision.crypto import b64, canonical, digest, load_key, sign, unb64
from reviewer_revision.harness import Deployment, PROJECT
from reviewer_revision.ledger import GENESIS, make_block, verify_chain
from reviewer_revision.profiles import VALIDATORS, required_rule_ids
from reviewer_revision.requests import binding, demo_request, make_request, sample_documents
from reviewer_revision.votes import make_vote, observe_equivocation, assess_votes
from reviewer_revision.benchmark import to_csv


ARTIFACT = canonical({"format": "toy-frozen-linear-model", "weights_ppm": [200000, -350000, 425000], "bias_ppm": 50000})


def payload(run, name, documents=None, risk="high"):
    return make_request(run.policy, name, ARTIFACT, documents if documents is not None else sample_documents(), ledger_id=run.trust["ledger_id"], risk_class=risk)


def submit(client, run, request):
    http = client.post(run.url + "/governance/submit", content=canonical(request), headers={"Content-Type": "application/json"})
    return http.status_code, http.json()


def verify_strict(credential, run, **options):
    return verify_credential(credential, run.trust, run.policy, **options)


def resign(credential, key):
    return add_issuer_proof(credential, key)


def rewrite_chain(blocks):
    edited = deepcopy(blocks)
    edited[0]["committed_at"] = "2000-01-01T00:00:00Z"
    previous = GENESIS
    for block in edited:
        block["previous_hash"] = previous
        block["block_hash"] = digest({name: value for name, value in block.items() if name != "block_hash"})
        previous = block["block_hash"]
    return edited


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    tests = []

    def record(name, expected, observed, **details):
        matches = expected == observed
        row = {"test": name, "expected": expected, "observed": observed, "matches_expected": matches, **details}
        tests.append(row)
        write_json(output / "adversarial_results.json", tests)
        print(f"{'PASS' if matches else 'UNEXPECTED'} {name}: {observed}", flush=True)
        if not matches:
            raise AssertionError(row)

    def record_http(name, run, request, expected, expected_count=None):
        code, response = submit(client, run, request)
        observed = response["status"] if code == 200 else f"HTTP {code}"
        detail = {"http_status": code, "status": observed, "committed": response.get("committed"), "approvals": response.get("assessment", {}).get("approvals", []), "rejections": response.get("assessment", {}).get("rejections", []), "missing": response.get("assessment", {}).get("missing", []), "validator_results": response.get("validator_results", [])}
        if expected_count is not None:
            assert len(detail["approvals"]) == expected_count, detail
        record(name, expected, observed, **detail)
        return response

    with TemporaryDirectory(prefix="governance-adversarial-") as runtime, Deployment(Path(runtime)) as deployment, httpx.Client(timeout=30, trust_env=False) as client:
        with deployment.new_run("equal-policy", "equal-quorum", via_proxy=False) as run:
            documents = sample_documents()
            documents["legal_review"]["legal_basis_documented"] = False
            request = payload(run, "equal-federal-reject", documents)
            result = record_http("equal_quorum_federal_rejection", run, request, "approved", 3)
            verified = verify_strict(result["credential"], run, original_request=request)
            record("equal_quorum_rejection_visible_in_credential", True, verified["valid"] and verified["rejection_count"] == 1, verification=verified)

        with deployment.new_run("governance-matrix", "mandatory-quorum", via_proxy=False) as run:
            documents = sample_documents()
            documents["legal_review"]["legal_basis_documented"] = False
            record_http("mandatory_federal_rejection", run, payload(run, "mandatory-federal-reject", documents), "rejected", 3)
            documents = sample_documents()
            documents["dataset_statement"]["privacy_review_documented"] = False
            record_http("mandatory_state_rejection", run, payload(run, "mandatory-state-reject", documents), "rejected", 3)
            documents = sample_documents()
            documents["responsible_ai_report"]["fairness_gap_ppm"] = 300000
            record_http("optional_responsible_ai_rejection", run, payload(run, "optional-fairness-reject", documents), "approved", 3)
            record_http("prohibited_risk_label_synthetic_case", run, payload(run, "prohibited-demo", risk="prohibited"), "rejected", 0)
            request = payload(run, "original-valid")
            original = record_http("all_scope_rules_pass", run, request, "approved", 4)
            record_http("duplicate_request", run, request, "HTTP 409")
            changed = deepcopy(request)
            changed["request_id"] = "metadata-mismatch"
            changed["model_record"]["intended_use"] = "Changed declared purpose"
            record_http("metadata_changed_without_hash_update", run, changed, "HTTP 400")
            changed["record_hash"] = digest(changed["model_record"])
            changed["request_id"] = "metadata-rehashed"
            record_http("self_asserted_metadata_changed_and_rehashed", run, changed, "approved", 4)
            changed = deepcopy(request)
            changed["request_id"] = "artifact-mismatch"
            changed["artifact_b64"] = b64(b"different synthetic model weights")
            record_http("artifact_bytes_changed", run, changed, "HTTP 400")
            changed = deepcopy(request)
            changed["request_id"] = "evidence-mismatch"
            changed["evidence_b64"]["validation_report"] = b64(b'{"accuracy_ppm":1000000}')
            record_http("evidence_bytes_changed", run, changed, "HTTP 400")
            for name, expected in (("industry", "approved"), ("federal", "pending")):
                service = deployment.validators[name]
                service.stop()
                try:
                    record_http(f"mandatory_profile_{name}_process_stopped", run, payload(run, f"offline-{name}"), expected, 3)
                finally:
                    service.start()
            deployment.validators["industry"].stop()
            deployment.validators["responsible-ai"].stop()
            try:
                record_http("mandatory_two_optional_processes_stopped", run, payload(run, "two-offline"), "pending", 2)
            finally:
                deployment.validators["industry"].start()
                deployment.validators["responsible-ai"].start()

            # The preceding parties retain exactly what was signed. Two conflicting
            # replies from a compromised key are constructed for the same request.
            federal_vote = next(row["vote"] for row in original["credential"]["credentialSubject"]["governanceDecision"]["validatorEvidence"] if row["vote"]["validator_id"] == "federal")
            federal_key = load_key(deployment.base / "validators/federal/private_key.pem")
            other_rules = deepcopy(federal_vote["rule_results"])
            other_rules[-1]["passed"] = False
            conflicting = make_vote("federal", federal_key, binding(request), other_rules, run.trust)
            conflicts = observe_equivocation([federal_vote, conflicting], run.policy, run.trust)
            record("cryptographic_equivocation_both_transcripts_observed", 1, len(conflicts))
            write_json(output / "equivocation_evidence.json", {"trust": run.trust, "policy": run.policy, "conflicts": conflicts})
            # A restart preserves the honest validator's vote reservation.
            service = deployment.validators["federal"]
            service.stop()
            service.start()
            repeated = client.post(service.url + "/review", json=request)
            assert repeated.status_code == 200
            modified = deepcopy(request)
            modified["model_record"]["intended_use"] = "Conflicting version under same request ID"
            modified["record_hash"] = digest(modified["model_record"])
            back = client.post(service.url + "/review", json=modified)
            record("honest_validator_refuses_conflicting_request_after_restart", 409, back.status_code, exact_retry_returns_prior_vote=repeated.json() == federal_vote)

            issuer_key = load_key(run.path / "issuer/private_key.pem")
            good = original["credential"]
            good_proof = verify_strict(good, run, original_request=request)
            record("offline_public_only_endorsements_and_artifact_check", True, good_proof["valid"] and good_proof["endorsements_valid"] and good_proof["artifact_checked"] and good_proof["evidence_content_checked"])
            tampered = deepcopy(good)
            tampered["credentialSubject"]["modelRecord"]["intended_use"] = "tampered"
            record("unsigned_credential_content_change", False, verify_strict(tampered, run)["valid"])
            record("presented_deployment_artifact_mismatch", False, verify_strict(good, run, expected_artifact=b"other artifact")["valid"])
            tampered = deepcopy(good)
            decision = tampered["credentialSubject"]["governanceDecision"]
            for row in decision["validatorEvidence"]:
                vote = row["vote"]
                vote["signature"] = sign(issuer_key, {key: value for key, value in vote.items() if key != "signature"})
                row["voteHash"] = digest(vote)
            forged = resign(tampered, issuer_key)
            verification = verify_strict(forged, run)
            record("compromised_coordinator_forges_endorsements", False, verification["valid"], outer_issuer_signature_valid=verification["issuer_proof_valid"], errors=verification["errors"])
            write_json(output / "coordinator_forgery_example.json", forged)
            tampered = deepcopy(good)
            decision = tampered["credentialSubject"]["governanceDecision"]
            decision["validatorEvidence"][0]["voteHash"] = "0" * 64
            record("compromised_coordinator_corrupts_vote_hash", False, verify_strict(resign(tampered, issuer_key), run)["valid"])
            tampered = deepcopy(good)
            decision = tampered["credentialSubject"]["governanceDecision"]
            decision["validatorEvidence"] = [decision["validatorEvidence"][0]] * 3
            decision["approvalCount"] = 3
            record("compromised_coordinator_duplicates_endorsement", False, verify_strict(resign(tampered, issuer_key), run)["valid"])
            tampered = deepcopy(good)
            decision = tampered["credentialSubject"]["governanceDecision"]
            decision["requiredQuorum"] = 1
            decision["mandatoryValidators"] = []
            record("compromised_coordinator_weakens_policy", False, verify_strict(resign(tampered, issuer_key), run)["valid"])
            tampered = deepcopy(good)
            tampered["credentialSubject"]["governanceDecision"]["request_id"] = "replayed-in-another-request"
            record("compromised_coordinator_replays_votes_for_new_request", False, verify_strict(resign(tampered, issuer_key), run)["valid"])
            revoked = deepcopy(run.trust)
            revoked["revoked_credential_ids"].append(good["id"])
            record("credential_revoked_in_independent_trust_snapshot", False, verify_credential(good, revoked, run.policy)["valid"])
            revoked = deepcopy(run.trust)
            revoked["revoked_key_ids"].append(run.trust["validators"]["federal"]["key_id"])
            record("validator_key_revoked_in_independent_trust_snapshot", False, verify_credential(good, revoked, run.policy)["valid"])

            export = run.export(client)
            checkpoint = run.anchor(client, export)
            witness_check = verify_membership(good, export["blocks"], checkpoint, run.trust, run.policy, original_request=request)
            record("externally_anchored_credential_membership", True, witness_check["valid"])
            rewrite = rewrite_chain(export["blocks"])
            record("full_rehash_evades_unanchored_hash_chain", True, verify_chain(rewrite, run.trust["ledger_id"])["valid"])
            record("full_rehash_detected_by_retained_checkpoint", False, verify_anchored_chain(rewrite, checkpoint, run.trust)["valid"])
            record("ledger_truncation_detected_by_retained_checkpoint", False, verify_anchored_chain(export["blocks"][:-1], checkpoint, run.trust)["valid"])
            response = client.post(run.witness.url + "/checkpoints", json={"blocks": rewrite, "credentials": export["credentials"]})
            record("witness_rejects_conflicting_reanchoring", 409, response.status_code)
            # Persisted witness state is independent of restarting the coordinator.
            run.witness.stop()
            run.witness.start()
            record("witness_checkpoint_survives_restart", True, client.get(run.witness.url + "/checkpoints/latest").json() == checkpoint)
            run.coordinator.stop()
            run.coordinator.start()
            record_http("coordinator_replay_rejected_after_restart", run, request, "HTTP 409")
            record("coordinator_ledger_unchanged_after_restart", True, run.export(client)["blocks"] == export["blocks"])
            tampered = deepcopy(checkpoint)
            tampered["block_hash"] = rewrite[-1]["block_hash"]
            tampered["signature"] = sign(issuer_key, {name: value for name, value in tampered.items() if name != "signature"})
            record("compromised_coordinator_cannot_sign_witness_checkpoint", False, verify_anchored_chain(rewrite, tampered, run.trust)["valid"])
            write_json(output / "positive_credential.json", good)
            write_json(output / "positive_request.json", request)
            write_json(output / "public_trust.json", run.trust)
            write_json(output / "policy.json", run.policy)
            write_json(output / "witness_checkpoint.json", checkpoint)
            write_json(output / "ledger.json", export)
            write_json(output / "fully_rehashed_ledger.json", {"blocks": rewrite})

            if shutil.which("node"):
                for name, file, expected in (("cross_runtime_node_accepts_genuine_credential", "positive_credential.json", True), ("cross_runtime_node_rejects_fabricated_endorsements", "coordinator_forgery_example.json", False)):
                    proc = subprocess.run(["node", str(PROJECT / "reviewer_revision/verify_crypto.mjs"), str(output / file), str(output / "public_trust.json"), str(output / "policy.json")], capture_output=True, text=True, check=False)
                    node = json.loads(proc.stdout)
                    assert proc.returncode == (0 if node["valid"] else 1), proc.stderr
                    record(name, expected, node["valid"], node_result=node)

        for mode, identifier, expected, approvals in (("wrong-record", "industry", "approved", 3), ("wrong-record", "federal", "pending", 3), ("wrong-key", "industry", "approved", 3)):
            with deployment.new_run(f"{mode}-{identifier}", "mandatory-quorum", via_proxy=False, attacks={identifier: mode}) as run:
                response = record_http(f"authenticated_{mode}_{identifier}", run, payload(run, f"{mode}-{identifier}"), expected, approvals)
                bad = next(row for row in response["validator_results"] if row["validator_id"] == identifier)
                assert bad["status"] == "invalid_vote", bad

        # Actual service-level delay above the configured timeout.
        for identifier, expected in (("industry", "approved"), ("federal", "pending")):
            deployment.set_faults(0, 0, overrides={identifier: {"latency_ms": 500}})
            with deployment.new_run(f"timeout-{identifier}", "mandatory-quorum", timeout=0.2) as run:
                response = record_http(f"response_timeout_{identifier}", run, payload(run, f"timeout-{identifier}"), expected, 3)
                delayed = next(row for row in response["validator_results"] if row["validator_id"] == identifier)
                assert delayed["status"] == "timeout", delayed
        deployment.set_faults(0, 0)

        # All honest reviewers reject this explicitly prohibited synthetic fixture.
        # Compromised reviewers produce genuine signatures over false pass results.
        # This measures the policy's limit, including expected false approval at
        # three compromised keys; the pass/fail label concerns experiment checks.
        for count in (0, 1, 2, 3, 4):
            names = list(VALIDATORS)[:count]
            with deployment.new_run(f"collusion-{count}", "mandatory-quorum", via_proxy=False, attacks={name: "force-approve" for name in names}) as run:
                request = payload(run, f"collusion-{count}", risk="prohibited")
                expected = "approved" if count >= 3 else "rejected"
                response = record_http(f"colluding_validator_keys_{count}", run, request, expected, count)
                if response["committed"]:
                    only = verify_strict(response["credential"], run)
                    full = verify_strict(response["credential"], run, original_request=request)
                    record(f"collusion_{count}_public_signature_only_check", True, only["valid"], limitation="Three compromised keys including mandatory roles can authorize false statements")
                    record(f"collusion_{count}_independent_evidence_rule_check", False, full["valid"])
        # The fourth role is optional, but both mandatory roles must be present.
        with deployment.new_run("collusion-no-mandatory", "mandatory-quorum", via_proxy=False, attacks={name: "force-approve" for name in ("state", "industry", "responsible-ai")}) as run:
            record_http("three_colluding_keys_without_mandatory_federal", run, payload(run, "collusion-no-federal", risk="prohibited"), "rejected", 3)

    flat = [{"test": row["test"], "expected": row["expected"], "observed": row["observed"], "matches_expected": row["matches_expected"], "approvals": ";".join(row.get("approvals", [])), "notes": row.get("limitation", "")} for row in tests]
    to_csv(output / "adversarial_results.csv", flat)
    summary = {"tests": len(tests), "matched_expected": sum(row["matches_expected"] for row in tests), "all_matched_expected": all(row["matches_expected"] for row in tests), "cross_runtime_node": shutil.which("node") is not None, "interpretation": "Expected outcomes include genuine uncovered limitations, not a claim that every attack is prevented."}
    write_json(output / "summary.json", summary)
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
