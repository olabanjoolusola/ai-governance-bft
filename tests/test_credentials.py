import copy
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from shared.credentials import (
    VC_CONTEXT,
    did_key,
    issue_governance_credential,
    verify_governance_credential,
)
from shared.models import EvidenceItem, GovernanceRequest, ModelRecord


class CredentialTests(unittest.TestCase):
    def setUp(self):
        self.private_key = Ed25519PrivateKey.generate()
        self.issuer = did_key(self.private_key)
        self.request = GovernanceRequest(
            request_id="credential-test-001",
            record_hash="a" * 64,
            policy_id="AI-GOV-HIGH-RISK",
            policy_version="2026.1",
            model_record=ModelRecord(
                model_id="credit-risk-model-001",
                version="1.0.0",
                artifact_hash="b" * 64,
                intended_use="Credit-risk decision support",
                risk_class="high",
                evidence={
                    "model_card": EvidenceItem(
                        uri="https://example.org/model-card",
                        sha256="c" * 64,
                    )
                },
            ),
        )
        self.votes = [
            {
                "validator_id": validator_id,
                "authority": authority,
                "decision": "approve",
                "signature": f"signature-{validator_id}",
            }
            for validator_id, authority in (
                ("federal", "Federal Regulator"),
                ("state", "State Regulator"),
                ("industry", "Industry Standards Body"),
            )
        ]
        self.credential = issue_governance_credential(
            private_key=self.private_key,
            request=self.request,
            approved_votes=self.votes,
            required_quorum=3,
            ledger_height=12,
            previous_hash="d" * 64,
        )

    def verify(self, credential, **kwargs):
        return verify_governance_credential(
            credential=credential,
            expected_issuer=kwargs.get("issuer", self.issuer),
            public_key=self.private_key.public_key(),
            expected_record_hash=kwargs.get("record_hash", "a" * 64),
        )

    def test_valid_credential(self):
        result = self.verify(self.credential)
        self.assertTrue(result["valid"], result["errors"])
        self.assertEqual(self.credential["@context"][0], VC_CONTEXT)
        self.assertEqual(
            self.credential["credentialSubject"]
            ["governanceDecision"]["approvalCount"],
            3,
        )

    def test_tampered_credential_is_rejected(self):
        tampered = copy.deepcopy(self.credential)
        tampered["credentialSubject"]["governanceDecision"][
            "decision"
        ] = "rejected"
        self.assertFalse(self.verify(tampered)["valid"])

    def test_wrong_issuer_is_rejected(self):
        wrong_issuer = did_key(Ed25519PrivateKey.generate())
        result = self.verify(self.credential, issuer=wrong_issuer)
        self.assertFalse(result["valid"])
        self.assertIn(
            "Credential issuer does not match the pinned issuer",
            result["errors"],
        )

    def test_wrong_model_hash_is_rejected(self):
        result = self.verify(self.credential, record_hash="e" * 64)
        self.assertFalse(result["valid"])
        self.assertIn(
            "Credential model-record hash does not match",
            result["errors"],
        )

    def test_wrong_signing_key_is_rejected(self):
        wrong_key = Ed25519PrivateKey.generate().public_key()
        result = verify_governance_credential(
            credential=self.credential,
            expected_issuer=self.issuer,
            public_key=wrong_key,
            expected_record_hash="a" * 64,
        )
        self.assertFalse(result["valid"])


if __name__ == "__main__":
    unittest.main()
