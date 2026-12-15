import tempfile
import time
import unittest
from pathlib import Path

from src.adam.commit_store import AdamCommitStore, APEXValidationError
from src.cryptic_policy.policy import (
    CCPPReceiptVerifier, append_policy_receipt, make_receipt_reference,
)


class AdamCCPPGateTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.ledger = self.root / "ccpp.jsonl"
        now = int(time.time())
        committed = append_policy_receipt(self.ledger, {
            "schema": "CRYPTIC-CCPP-ADAM-STATE-ADMISSION/1",
            "purpose": "adam-state-commit",
            "issued_at": now - 1,
            "expires_at": now + 120,
            "consent_granted": True,
            "authorized": True,
        })
        self.reference = make_receipt_reference(committed, ledger_id="cryptic-main")
        self.verifier = CCPPReceiptVerifier(self.ledger, ledger_id="cryptic-main")
        self.store = AdamCommitStore(
            self.root / "adam.sqlite3",
            ccpp_receipt_verifier=self.verifier,
            require_ccpp=True,
        )

    def tearDown(self):
        self.temp.cleanup()

    def commit(self, reference):
        return self.store.commit(
            height=1, candidate_digest="a" * 64, parent_hash="0" * 64,
            state_bytes=b"validated-adam-state", certificate_digest="b" * 64,
            receipt={"schema": "ADAM/APEX-RECEIPT/1", "apex_result": "ACCEPT"},
            ccpp_receipt=reference,
        )

    def test_adam_commit_requires_ccpp_reference(self):
        with self.assertRaisesRegex(APEXValidationError, "ADAM_CCPP_RECEIPT_REQUIRED"):
            self.store.commit(
                height=1, candidate_digest="a" * 64, parent_hash="0" * 64,
                state_bytes=b"state", certificate_digest="b" * 64,
                receipt={"schema": "ADAM/APEX-RECEIPT/1"},
            )

    def test_adam_commit_accepts_verified_ccpp_reference_and_persists_it(self):
        result = self.commit(self.reference)
        self.assertTrue(result["committed"])
        stored = self.store.get_commit(1)
        self.assertEqual(stored["receipt"]["ccpp_receipt"], self.reference)

    def test_adam_commit_rejects_tampered_or_wrong_ledger_reference(self):
        tampered = {**self.reference, "record_hash": "f" * 64}
        with self.assertRaisesRegex(APEXValidationError, "ADAM_CCPP_RECEIPT_REJECTED"):
            self.commit(tampered)
        wrong_ledger = {**self.reference, "ledger_id": "other-ledger"}
        with self.assertRaisesRegex(APEXValidationError, "ADAM_CCPP_RECEIPT_REJECTED"):
            self.commit(wrong_ledger)


if __name__ == "__main__":
    unittest.main()
