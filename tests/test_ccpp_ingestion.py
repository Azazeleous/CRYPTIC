import json
import tempfile
import unittest
from pathlib import Path

from src.cryptic_policy.pipeline import CCPPIngestionGateway
from src.cryptic_policy.policy import CCPPContext, CCPPError, append_policy_receipt, verify_policy_ledger
from src.ingestion.source_registry import SourceDescriptor, SourcePage


class CCPPIngestionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.descriptor = SourceDescriptor(
            source_id="local.archive", source_kind="local_file",
            endpoint="file:///private/archive", auth_mode="device_identity",
            rate_limit_per_minute=60, max_page_size=10,
            pagination_mode="none", schema_id="archive.page.v1",
        )
        self.page = SourcePage(
            source_id="local.archive", schema_id="archive.page.v1",
            observed_at=1764650000, items=({"text": "private conversation"},),
        )
        self.key = bytes(range(32))
        self.gateway = CCPPIngestionGateway(
            vault_dir=self.root / "vault",
            receipt_ledger=self.root / "ledger.jsonl",
            context_for_source=lambda d: CCPPContext(
                source_id=d.source_id, purpose="authorized-history-ingestion",
                classification="confidential", consent_granted=True,
                authorized=True, segment_bytes=32,
            ),
            key_provider=lambda context: self.key,
            key_ref="test-key-ref-not-secret",
        )

    def tearDown(self):
        self.temp.cleanup()

    def test_stores_ciphertext_and_commits_receipt(self):
        result = self.gateway.seal_page(self.descriptor, self.page)
        self.assertTrue(result["round_trip_verified"])
        stored = (self.root / "vault" / result["object_path"]).read_text()
        self.assertNotIn("private conversation", stored)
        self.assertTrue(verify_policy_ledger(self.root / "ledger.jsonl")["valid"])
        self.assertEqual(self.gateway.audit()["valid"], True)

    def test_denies_missing_authorization(self):
        gateway = CCPPIngestionGateway(
            vault_dir=self.root / "denied-vault",
            receipt_ledger=self.root / "denied-ledger.jsonl",
            context_for_source=lambda d: CCPPContext(
                source_id=d.source_id, purpose="history",
                classification="confidential", consent_granted=False,
                authorized=True,
            ),
            key_provider=lambda context: self.key,
            key_ref="test-key",
        )
        with self.assertRaisesRegex(ValueError, "source_not_authorized"):
            gateway.seal_page(self.descriptor, self.page)

    def test_rejects_non_32_byte_key(self):
        gateway = CCPPIngestionGateway(
            vault_dir=self.root / "bad-key-vault",
            receipt_ledger=self.root / "bad-key-ledger.jsonl",
            context_for_source=lambda d: CCPPContext(
                source_id=d.source_id, purpose="history",
                classification="confidential", consent_granted=True,
                authorized=True,
            ),
            key_provider=lambda context: b"short",
            key_ref="test-key",
        )
        with self.assertRaisesRegex(ValueError, "key_provider_must_return_32_byte_key"):
            gateway.seal_page(self.descriptor, self.page)


    def test_refuses_append_after_existing_ledger_tampering(self):
        ledger = self.root / "tampered.jsonl"
        append_policy_receipt(ledger, {"action": "first"})
        original = ledger.read_text()
        ledger.write_text(original.replace('"action":"first"', '"action":"forged"'))
        with self.assertRaisesRegex(CCPPError, "ledger_chain_invalid"):
            append_policy_receipt(ledger, {"action": "must-not-append"})
        self.assertNotIn("must-not-append", ledger.read_text())



if __name__ == "__main__":
    unittest.main()
