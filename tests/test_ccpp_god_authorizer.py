import tempfile
import time
import unittest
from pathlib import Path

from src.consensus.gcf import canonical_bytes, sha256_hex
from src.cryptic_policy.policy import (
    CCPPReceiptVerifier, append_policy_receipt, make_receipt_reference,
)
from src.governance.god_adapter import GODNetworkAuthorizer


class AllowingGODGate:
    def runnable(self, capability, endpoint):
        return {"allowed": True, "reason": "test_allow"}


class DenyingGODGate:
    def runnable(self, capability, endpoint):
        return {"allowed": False, "reason": "operator_policy_denied"}


class GODCCPPAdmissionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.ledger = Path(self.temp.name) / "god-ccpp.jsonl"
        self.ledger_id = "god-test-ledger"
        self.proposal = {
            "network_id": "hccgn-test", "epoch": 3, "height": 7,
            "round": 0, "proposer_id": "validator-a", "nonce": "n" * 32,
        }
        self.verifier = CCPPReceiptVerifier(self.ledger, ledger_id=self.ledger_id)

    def tearDown(self):
        self.temp.cleanup()

    def make_reference(self, resource=None):
        now = int(time.time())
        self.proposal["issued_at"] = now
        self.proposal["expires_at"] = now + 3600
        digest = resource or sha256_hex(canonical_bytes(dict(self.proposal)))
        receipt = append_policy_receipt(self.ledger, {
            "schema": "CRYPTIC-CCPP-GOD-AUTHORIZATION/1",
            "action": "god.stage.admit",
            "purpose": "god-stage-admission",
            "stage": "gcf-proposal",
            "resource": digest,
            "issued_at": now - 1,
            "expires_at": now + 120,
            "consent_granted": True,
            "authorized": True,
        })
        return make_receipt_reference(receipt, ledger_id=self.ledger_id)

    def authorizer(self, gate=None, resource=None):
        reference = self.make_reference(resource)
        return GODNetworkAuthorizer(
            gate or AllowingGODGate(),
            endpoint="https://consensus.invalid",
            ccpp_receipt_verifier=self.verifier,
            ccpp_receipt_resolver=lambda proposal: reference,
            require_ccpp=True,
        )

    def test_god_authorizer_requires_fresh_proposal_bound_ccpp_receipt(self):
        result = self.authorizer()("gcf.propose", self.proposal)
        self.assertTrue(result.allowed)
        self.assertEqual(result.reason, "GOD_AUTHORIZED_GCF_PROPOSAL")

    def test_wrong_proposal_receipt_is_denied(self):
        result = self.authorizer(resource="0" * 64)("gcf.propose", self.proposal)
        self.assertFalse(result.allowed)
        self.assertEqual(result.reason, "CCPP_GOD_RECEIPT_REJECTED")

    def test_existing_god_policy_remains_an_independent_gate(self):
        result = self.authorizer(DenyingGODGate())("gcf.propose", self.proposal)
        self.assertFalse(result.allowed)
        self.assertEqual(result.reason, "operator_policy_denied")

    def test_missing_ccpp_configuration_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "GOD_CCPP_RECEIPT_CONFIGURATION_REQUIRED"):
            GODNetworkAuthorizer(AllowingGODGate(), require_ccpp=True)


    def test_historical_verification_uses_signed_proposal_time(self):
        now = int(time.time())
        committed = append_policy_receipt(self.ledger, {
            "schema": "CRYPTIC-CCPP-GOD-AUTHORIZATION/1",
            "action": "god.stage.admit", "purpose": "god-stage-admission",
            "stage": "gcf-proposal", "resource": "historical-proposal",
            "issued_at": now - 1, "expires_at": now + 30,
            "consent_granted": True, "authorized": True,
        })
        reference = make_receipt_reference(committed, ledger_id=self.ledger_id)
        expired_now = CCPPReceiptVerifier(
            self.ledger, ledger_id=self.ledger_id, clock=lambda: now + 60,
        )
        self.assertFalse(expired_now(reference)["valid"])
        self.assertTrue(expired_now.verify_at(reference, now + 5)["valid"])



if __name__ == "__main__":
    unittest.main()
