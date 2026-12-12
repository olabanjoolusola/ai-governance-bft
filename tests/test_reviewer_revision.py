from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4
import hashlib
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from reviewer_revision.bootstrap import key_entry
from reviewer_revision.checkpoints import WitnessStore, verify_anchored_chain, verify_membership
from reviewer_revision.credentials import add_issuer_proof, check_issuer_proof, issue_credential, proof_input, verify_credential
from reviewer_revision.crypto import b64, canonical, digest, multibase_signature, sign, strict_json, unb64
from reviewer_revision.ledger import GENESIS, CoordinatorStore, make_block, verify_chain
from reviewer_revision.profiles import VALIDATORS, evaluate_rules, make_policy, validate_trust
from reviewer_revision.requests import binding, demo_request, make_request, parse_request, sample_documents
from reviewer_revision.votes import VoteStore, assess_votes, make_vote, observe_equivocation


class RevisionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.keys = {name: Ed25519PrivateKey.generate() for name in [*VALIDATORS, "issuer", "witness"]}
        self.trust = {"schema": "governance-trust-v2", "ledger_id": f"urn:uuid:{uuid4()}", "issuer": key_entry(self.keys["issuer"]), "witness": key_entry(self.keys["witness"]), "validators": {name: {**role, **key_entry(self.keys[name])} for name, role in VALIDATORS.items()}, "revoked_key_ids": [], "revoked_credential_ids": []}
        self.policy = make_policy("mandatory-quorum")
        self.request = demo_request(self.policy, "unit-request", self.trust["ledger_id"])
        self.votes = self.votes_for(self.request, self.policy)

    def votes_for(self, request, policy):
        request, documents = parse_request(request, policy, self.trust["ledger_id"])
        return [make_vote(name, self.keys[name], binding(request), evaluate_rules(policy, name, request["model_record"], documents), self.trust) for name in VALIDATORS]

    def credential(self, request=None, votes=None, policy=None, height=0, previous=GENESIS):
        request = request or self.request
        policy = policy or self.policy
        votes = self.votes if votes is None else votes
        assessment = assess_votes(votes, binding(request), policy, self.trust)
        return issue_credential(self.keys["issuer"], request, policy, self.trust, assessment, height, previous)

    def verify(self, credential, **kwargs):
        return verify_credential(credential, self.trust, self.policy, **kwargs)

    def test_valid_public_only_and_full_evidence(self):
        credential = self.credential()
        check = self.verify(credential)
        self.assertTrue(check["valid"], check)
        self.assertTrue(check["endorsements_valid"])
        self.assertFalse(check["artifact_checked"])
        check = self.verify(credential, original_request=self.request)
        self.assertTrue(check["valid"], check)
        self.assertTrue(check["artifact_checked"] and check["evidence_content_checked"])

    def test_substituted_artifact_bytes(self):
        bad = deepcopy(self.request)
        bad["artifact_b64"] = b64(b"changed model")
        with self.assertRaisesRegex(ValueError, "artifact"):
            parse_request(bad, self.policy, self.trust["ledger_id"])
        self.assertFalse(self.verify(self.credential(), expected_artifact=b"changed model")["valid"])

    def test_substituted_evidence_bytes(self):
        bad = deepcopy(self.request)
        bad["evidence_b64"]["validation_report"] = b64(canonical({"accuracy_ppm": 1000000}))
        with self.assertRaisesRegex(ValueError, "Evidence digest mismatch"):
            parse_request(bad, self.policy)

    def test_edits_with_new_digest_are_a_new_submission_not_an_integrity_failure(self):
        new = deepcopy(self.request)
        new["model_record"]["intended_use"] = "Changed applicant assertion"
        new["record_hash"] = digest(new["model_record"])
        parse_request(new, self.policy)
        assessment = assess_votes(self.votes, binding(new), self.policy, self.trust)
        self.assertEqual(assessment["approvals"], [])
        self.assertFalse(self.verify(self.credential(), expected_record_hash=new["record_hash"])["valid"])

    def test_mandatory_reject_and_missing(self):
        docs = sample_documents()
        docs["legal_review"]["legal_basis_documented"] = False
        request = make_request(self.policy, "mandatory-refused", b"artifact", docs, ledger_id=self.trust["ledger_id"])
        votes = self.votes_for(request, self.policy)
        assessment = assess_votes(votes, binding(request), self.policy, self.trust)
        self.assertEqual((assessment["status"], len(assessment["approvals"])), ("rejected", 3))
        self.assertEqual(assess_votes(self.votes[1:], binding(self.request), self.policy, self.trust)["status"], "pending")
        self.assertEqual(assess_votes(self.votes[:3], binding(self.request), self.policy, self.trust)["status"], "approved")

    def test_equal_quorum_can_accept_despite_federal_reject(self):
        policy = make_policy("equal-quorum")
        docs = sample_documents()
        docs["legal_review"]["legal_basis_documented"] = False
        request = make_request(policy, "equal-refused", b"artifact", docs, ledger_id=self.trust["ledger_id"])
        assessment = assess_votes(self.votes_for(request, policy), binding(request), policy, self.trust)
        self.assertEqual((assessment["status"], assessment["rejections"]), ("approved", ["federal"]))

    def test_no_approval_if_two_missing(self):
        self.assertEqual(assess_votes(self.votes[:2], binding(self.request), self.policy, self.trust)["status"], "pending")

    def test_all_required_policy_blocks_optional_negative_or_outage(self):
        policy = make_policy("all-required")
        request = demo_request(policy, "strict-outage", self.trust["ledger_id"])
        votes = self.votes_for(request, policy)
        self.assertEqual(assess_votes(votes[:-1], binding(request), policy, self.trust)["status"], "pending")
        docs = sample_documents()
        docs["validation_report"]["accuracy_ppm"] = 47000
        request = make_request(policy, "strict-rejection", b"poor-artifact", docs, ledger_id=self.trust["ledger_id"])
        self.assertEqual(assess_votes(self.votes_for(request, policy), binding(request), policy, self.trust)["status"], "rejected")

    def test_key_rotation_changes_pins_but_archived_trust_can_verify_history(self):
        credential = self.credential()
        old_trust = deepcopy(self.trust)
        replacement = Ed25519PrivateKey.generate()
        self.trust["issuer"] = key_entry(replacement)
        self.assertFalse(self.verify(credential)["valid"])
        self.assertTrue(verify_credential(credential, old_trust, self.policy)["valid"])
        old_trust["revoked_key_ids"].append(old_trust["issuer"]["key_id"])
        self.assertFalse(verify_credential(credential, old_trust, self.policy)["valid"])

    def test_cross_ledger_vote_binding(self):
        other = deepcopy(self.request)
        other["ledger_id"] = f"urn:uuid:{uuid4()}"
        assessment = assess_votes(self.votes, binding(other), self.policy, self.trust)
        self.assertEqual(assessment["approvals"], [])
        self.assertEqual(len(assessment["invalid"]), 4)

    def test_compromised_issuer_cannot_forge_three_validator_endorsements(self):
        altered = self.credential()
        rows = altered["credentialSubject"]["governanceDecision"]["validatorEvidence"]
        for row in rows:
            row["vote"]["signature"] = b64(self.keys["issuer"].sign(canonical({k: v for k, v in row["vote"].items() if k != "signature"})))
            row["voteHash"] = digest(row["vote"])
        check = self.verify(add_issuer_proof(altered, self.keys["issuer"]))
        self.assertTrue(check["issuer_proof_valid"])
        self.assertFalse(check["valid"])

    def test_bad_vote_hash_even_if_issuer_resigns(self):
        altered = self.credential()
        altered["credentialSubject"]["governanceDecision"]["validatorEvidence"][0]["voteHash"] = "0" * 64
        check = self.verify(add_issuer_proof(altered, self.keys["issuer"]))
        self.assertFalse(check["valid"])
        self.assertIn("hash", check["errors"][0].lower())

    def test_issuer_cannot_lower_quorum_or_duplicate_votes(self):
        altered = self.credential()
        decision = altered["credentialSubject"]["governanceDecision"]
        decision["requiredQuorum"] = 1
        self.assertFalse(self.verify(add_issuer_proof(altered, self.keys["issuer"]))["valid"])
        altered = self.credential()
        decision = altered["credentialSubject"]["governanceDecision"]
        decision["validatorEvidence"] = [decision["validatorEvidence"][0]] * 3
        decision["approvalCount"] = 3
        self.assertFalse(self.verify(add_issuer_proof(altered, self.keys["issuer"]))["valid"])

    def test_old_endorsement_cannot_be_replayed_on_new_request(self):
        altered = self.credential()
        altered["credentialSubject"]["governanceDecision"]["request_id"] = "different-request"
        self.assertFalse(self.verify(add_issuer_proof(altered, self.keys["issuer"]))["valid"])

    def test_unpinned_validator_key_and_revocation(self):
        bad = deepcopy(self.votes[0])
        payload = {name: value for name, value in bad.items() if name != "signature"}
        bad["signature"] = sign(Ed25519PrivateKey.generate(), payload)
        assessment = assess_votes([bad, *self.votes[1:]], binding(self.request), self.policy, self.trust)
        self.assertEqual(assessment["status"], "pending")
        credential = self.credential()
        self.trust["revoked_key_ids"].append(self.trust["validators"]["state"]["key_id"])
        self.assertFalse(self.verify(credential)["valid"])

    def test_revoked_credential_and_issuer(self):
        credential = self.credential()
        self.trust["revoked_credential_ids"].append(credential["id"])
        self.assertFalse(self.verify(credential)["valid"])
        self.trust["revoked_credential_ids"].clear()
        self.trust["revoked_key_ids"].append(self.trust["issuer"]["key_id"])
        self.assertFalse(self.verify(credential)["valid"])

    def test_duplicate_public_keys_rejected(self):
        bad = deepcopy(self.trust)
        for field in ("public_key", "key_id"):
            bad["validators"]["state"][field] = bad["validators"]["federal"][field]
        with self.assertRaises(ValueError):
            validate_trust(bad)

    def test_equivocation_disclosed_and_honest_store_persistent(self):
        false_rules = deepcopy(self.votes[0]["rule_results"])
        false_rules[0]["passed"] = False
        conflict = make_vote("federal", self.keys["federal"], binding(self.request), false_rules, self.trust)
        self.assertEqual(len(observe_equivocation([self.votes[0], conflict], self.policy, self.trust)), 1)
        assessment = assess_votes([*self.votes, conflict], binding(self.request), self.policy, self.trust)
        self.assertEqual(assessment["equivocators"], ["federal"])
        self.assertEqual(assessment["status"], "pending")
        req, docs = parse_request(self.request, self.policy)
        store_path = self.root / "votes.sqlite3"
        first = VoteStore(store_path).review("federal", self.keys["federal"], req, docs, self.policy, self.trust)
        self.assertEqual(first, VoteStore(store_path).review("federal", self.keys["federal"], req, docs, self.policy, self.trust))
        changed = deepcopy(req)
        changed["model_record"]["intended_use"] = "changed"
        changed["record_hash"] = digest(changed["model_record"])
        with self.assertRaisesRegex(ValueError, "Conflicting request"):
            VoteStore(store_path).review("federal", self.keys["federal"], changed, docs, self.policy, self.trust)

    def test_coordinator_replay_and_credential_atomicity(self):
        path = self.root / "coordinator.sqlite3"
        store = CoordinatorStore(path, self.trust, self.policy)
        self.assertTrue(store.reserve(self.request))
        self.assertFalse(store.reserve(self.request))
        assessment = assess_votes(self.votes, binding(self.request), self.policy, self.trust)
        out = store.finalize(self.request, self.keys["issuer"], assessment, {})
        self.assertTrue(out["committed"])
        store = CoordinatorStore(path, self.trust, self.policy)
        self.assertFalse(store.reserve(self.request))
        self.assertEqual(store.counts()["blocks"], store.counts()["credentials"])
        self.assertTrue(store.lookup(self.request["request_id"])["response"]["committed"])

    def test_checkpoint_detects_recomputed_history_and_truncation(self):
        c1 = self.credential()
        b1 = make_block(c1, self.trust)
        req2 = demo_request(self.policy, "second-request", self.trust["ledger_id"])
        c2 = self.credential(req2, self.votes_for(req2, self.policy), height=1, previous=b1["block_hash"])
        b2 = make_block(c2, self.trust)
        blocks, credentials = [b1, b2], [c1, c2]
        witness = WitnessStore(self.root / "witness.sqlite3", self.keys["witness"], self.trust, self.policy)
        anchor = witness.anchor(blocks, credentials)
        self.assertTrue(verify_membership(c2, blocks, anchor, self.trust, self.policy)["valid"])
        witness = WitnessStore(self.root / "witness.sqlite3", self.keys["witness"], self.trust, self.policy)
        self.assertEqual(witness.latest(), anchor)
        with self.assertRaisesRegex(ValueError, "another ledger"):
            WitnessStore(self.root / "witness.sqlite3", self.keys["witness"], self.trust, make_policy("all-required"))
        rewritten = deepcopy(blocks)
        rewritten[-1]["committed_at"] = "2000-01-01T00:00:00Z"
        rewritten[-1]["block_hash"] = digest({k: v for k, v in rewritten[-1].items() if k != "block_hash"})
        self.assertTrue(verify_chain(rewritten, self.trust["ledger_id"])["valid"])
        self.assertFalse(verify_anchored_chain(rewritten, anchor, self.trust)["valid"])
        self.assertFalse(verify_anchored_chain(blocks[:1], anchor, self.trust)["valid"])
        with self.assertRaises(ValueError):
            witness.anchor(rewritten, credentials)

    def test_witness_rejects_forged_credential(self):
        credential = self.credential()
        credential["credentialSubject"]["governanceDecision"]["validatorEvidence"] = []
        credential["credentialSubject"]["governanceDecision"]["approvalCount"] = 0
        credential = add_issuer_proof(credential, self.keys["issuer"])
        witness = WitnessStore(self.root / "witness.sqlite3", self.keys["witness"], self.trust, self.policy)
        with self.assertRaisesRegex(ValueError, "credential"):
            witness.anchor([make_block(credential, self.trust)], [credential])

    def test_jcs_subset_utf16_and_invalid_inputs(self):
        self.assertEqual(canonical({"\ue000": 2, "\U00010000": 1}), '{"𐀀":1,"\ue000":2}'.encode())
        with self.assertRaises(ValueError):
            canonical({"x": 1.5})
        with self.assertRaises(ValueError):
            strict_json(b'{"x":1,"x":2}')
        with self.assertRaises(ValueError):
            canonical(2**53)
        with self.assertRaises(UnicodeError):
            canonical("\ud800")

    def test_w3c_published_jcs_cryptographic_vector(self):
        # W3C Data Integrity EdDSA recommendation, 15 May 2025, appendix B.3.
        # Reconstruct examples 30 and 33 and compare the exact published digests
        # and signature (example 37). No network or remote context resolution.
        from reviewer_revision.crypto import base58btc_decode, did_for_key
        private = base58btc_decode("3u2en7t5LR2WtQH5PfFqMqwVHBeXouLzo6haApm8XHqvjxq")
        self.assertEqual(private[:2], b"\x80\x26")
        key = Ed25519PrivateKey.from_private_bytes(private[2:])
        doc = {"@context": ["https://www.w3.org/ns/credentials/v2", "https://www.w3.org/ns/credentials/examples/v2"], "id": "urn:uuid:58172aac-d8ba-11ed-83dd-0b3aef56cc33", "type": ["VerifiableCredential", "AlumniCredential"], "issuer": "https://vc.example/issuers/5678", "validFrom": "2023-01-01T00:00:00Z", "credentialSubject": {"id": "did:example:abcdefgh", "alumniOf": "The School of Examples"}, "name": "Alumni Credential", "description": "A minimum viable example of an Alumni Credential."}
        did = did_for_key(key)
        proof = {"type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022", "created": "2023-02-24T23:36:38Z", "verificationMethod": did + "#" + did.removeprefix("did:key:"), "proofPurpose": "assertionMethod", "@context": doc["@context"]}
        message = proof_input(doc, proof)
        self.assertEqual(message.hex(), "66ab154f5c2890a140cb8388a22a160454f80575f6eae09e5a097cabe539a1db59b7cb6251b8991add1ce0bc83107e3db9dbbab5bd2c28f687db1a03abc92f19")
        signature = multibase_signature("z2HnFSSPPBzR36zdDgK8PbEHeXbR56YF24jwMpt3R1eHXQzJDMWS93FCzpvJpwTWd3GAVFuUfjoJdcnTMuVor51aX")
        self.assertEqual(key.sign(message), signature)
        key.public_key().verify(signature, message)


if __name__ == "__main__":
    unittest.main()
