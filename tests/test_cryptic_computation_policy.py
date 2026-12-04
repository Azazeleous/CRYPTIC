import json
import tempfile
import unittest
from pathlib import Path

from src.cryptic_policy.policy import (
    CCPPContext, CCPPError, decrypt_object, encrypt_object,
    evaluate_inverse_admission, verify_policy_ledger,
)
from src.mining.governed_adapter import GovernedMiningError, governed_mine
from src.mining.unified_engine import (
    PROFILE_FOUR_LANE_SHA256, UnifiedMiningEngine,
)


class CCPPTests(unittest.TestCase):
    def setUp(self):
        self.key = bytes(range(32))
        self.context = CCPPContext(
            source_id="test-fixture", purpose="test-roundtrip",
            classification="confidential", consent_granted=True,
            authorized=True, max_bytes=4096, segment_bytes=17,
            object_id="ccpp-test-object",
        )

    def test_aes_gcm_segmented_round_trip(self):
        payload = bytes(range(256)) * 5
        envelope = encrypt_object(payload, self.context, self.key)
        self.assertGreater(len(envelope.segments), 1)
        self.assertEqual(decrypt_object(envelope, self.key), payload)

    def test_ciphertext_tampering_fails_closed(self):
        envelope = encrypt_object(b"secret", self.context, self.key).to_dict()
        envelope["segments"][0]["ciphertext_b64"] = "AAAA"
        with self.assertRaises(CCPPError):
            decrypt_object(envelope, self.key)

    def test_wrong_key_fails_authentication(self):
        envelope = encrypt_object(b"secret", self.context, self.key)
        with self.assertRaises(CCPPError):
            decrypt_object(envelope, bytes(reversed(range(32))))

    def test_missing_consent_or_authorization_is_rejected(self):
        denied = CCPPContext(
            source_id="test", purpose="test", classification="internal",
            consent_granted=False, authorized=True,
        )
        with self.assertRaisesRegex(CCPPError, "authorization_or_consent_missing"):
            encrypt_object(b"x", denied, self.key)

    def test_inverse_admission_requires_all_four_gates(self):
        complete = {
            "bijectivity_proven": True, "parameters_preserved": True,
            "dependencies_preserved": True, "round_trip_verified": True,
        }
        self.assertTrue(evaluate_inverse_admission(complete).execution_authorized)
        for key in complete:
            evidence = dict(complete)
            evidence[key] = False
            result = evaluate_inverse_admission(evidence)
            self.assertEqual(result.status, "HELD")
            self.assertFalse(result.execution_authorized)

    def test_unknown_inverse_evidence_is_held(self):
        result = evaluate_inverse_admission({})
        self.assertEqual(result.passed, 0)
        self.assertEqual(result.required, 4)
        self.assertEqual(result.status, "HELD")

    def test_hash_chained_policy_ledger_detects_tampering(self):
        from src.cryptic_policy.policy import append_policy_receipt
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "ccpp.jsonl"
            append_policy_receipt(path, {"action": "ingest", "object": "a"})
            append_policy_receipt(path, {"action": "verify", "object": "a"})
            self.assertTrue(verify_policy_ledger(path)["valid"])
            lines = path.read_text().splitlines()
            row = json.loads(lines[0])
            row["event"]["action"] = "altered"
            lines[0] = json.dumps(row)
            path.write_text("\n".join(lines) + "\n")
            self.assertFalse(verify_policy_ledger(path)["valid"])

    def test_governed_miner_requires_authorization_and_records_verified_result(self):
        with tempfile.TemporaryDirectory() as temp:
            ledger = Path(temp) / "mining-policy.jsonl"
            engine = UnifiedMiningEngine()
            result = governed_mine(
                engine, PROFILE_FOUR_LANE_SHA256,
                source_id="local-regtest", purpose="bounded-regression-test",
                consent_granted=True, authorized=True, receipt_ledger=ledger,
                header=b"ccpp governed miner", target=(1 << 256) - 1,
                start_nonce=0, max_attempts=8,
            )
            self.assertEqual(result["status"], "ADMITTED")
            self.assertTrue(result["mining_receipt"]["verified"])
            self.assertTrue(verify_policy_ledger(ledger)["valid"])

    def test_governed_miner_does_not_execute_without_explicit_grant(self):
        with tempfile.TemporaryDirectory() as temp:
            with self.assertRaisesRegex(GovernedMiningError, "authorization_or_consent_missing"):
                governed_mine(
                    UnifiedMiningEngine(), PROFILE_FOUR_LANE_SHA256,
                    source_id="local-regtest", purpose="test",
                    consent_granted=True, authorized=False,
                    receipt_ledger=Path(temp) / "policy.jsonl",
                    header=b"x", target=(1 << 256) - 1, max_attempts=1,
                )


if __name__ == "__main__":
    unittest.main()
