import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from src.cryptic_policy.policy import append_policy_receipt
from src.cryptic_policy.sentinel import CCPPSentinel


class CCPPSentinelTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.ledger = self.root / "ledger.jsonl"

    def tearDown(self):
        self.temp.cleanup()

    def test_missing_ledger_is_hold(self):
        result = CCPPSentinel(self.ledger).audit()
        self.assertEqual(result["status"], "HOLD")
        self.assertFalse(result["valid"])

    def test_valid_chain_passes(self):
        append_policy_receipt(self.ledger, {"action": "audit-probe"})
        result = CCPPSentinel(self.ledger).audit()
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["records"], 1)

    def test_unauthorized_event_alerts(self):
        append_policy_receipt(self.ledger, {
            "schema": "CRYPTIC-CCPP-MINING-ADMISSION/1",
            "consent_granted": True, "authorized": False,
            "receipt_verified": True,
        })
        result = CCPPSentinel(self.ledger).audit()
        self.assertEqual(result["status"], "ALERT")
        self.assertIn("unauthorized_event:1", result["findings"])

    def test_encrypted_vault_object_is_checked(self):
        vault = self.root / "vault"
        vault.mkdir()
        envelope = {"schema": "CRYPTIC-CCPP-ENVELOPE/1",
                    "object_id": "object-1", "segments": [{"index": 0}]}
        raw = json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode()
        (vault / "object-1.ccpp.json").write_bytes(raw)
        append_policy_receipt(self.ledger, {
            "schema": "CRYPTIC-CCPP-INGESTION-OBJECT/1",
            "source_id": "source:test", "object_id": "object-1",
            "object_path": "object-1.ccpp.json",
            "object_sha256": hashlib.sha256(raw).hexdigest(),
            "consent_granted": True, "authorized": True,
        })
        result = CCPPSentinel(self.ledger, vault_dir=vault).audit()
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["checked_objects"], 1)

    def test_missing_or_tampered_vault_object_alerts(self):
        vault = self.root / "vault"
        vault.mkdir()
        append_policy_receipt(self.ledger, {
            "schema": "CRYPTIC-CCPP-INGESTION-OBJECT/1",
            "source_id": "source:test", "object_id": "object-2",
            "object_path": "object-2.ccpp.json", "object_sha256": "a" * 64,
            "consent_granted": True, "authorized": True,
        })
        result = CCPPSentinel(self.ledger, vault_dir=vault).audit()
        self.assertEqual(result["status"], "ALERT")
        self.assertIn("vault_object_missing:1", result["findings"])


if __name__ == "__main__":
    unittest.main()
