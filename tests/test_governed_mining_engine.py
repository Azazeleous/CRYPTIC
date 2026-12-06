import time
import unittest

from src.mining.governed_engine import GovernedMiningEngine
from src.mining.thermal_governor import PowerSample
from src.mining.unified_engine import (
    PROFILE_FOUR_LANE_SHA256,
    PROFILE_SHA256D_80,
    MiningEngineError,
)


class GovernedMiningEngineTests(unittest.TestCase):
    def test_over_limit_sample_denies_before_mining(self):
        runner = GovernedMiningEngine(
            lambda: PowerSample(120.0, "test-meter", time.monotonic()),
            max_power_watts=100.0,
        )
        with self.assertRaisesRegex(MiningEngineError, "thermal_admission_denied"):
            runner.mine(
                PROFILE_FOUR_LANE_SHA256,
                header=b"bounded-test",
                target=(1 << 256) - 1,
                start_nonce=0,
                max_attempts=2,
                workers=1,
            )
        self.assertGreater(runner.governor.multiplier, 0.0)

    def test_admitted_run_carries_power_evidence_into_receipt_and_ledger(self):
        events = []

        def append(event_type, payload):
            events.append((event_type, payload))
            return {"record_hash": "a" * 64, "sequence": len(events)}

        runner = GovernedMiningEngine(
            lambda: PowerSample(50.0, "test-meter", time.monotonic(), 1.0),
            max_power_watts=100.0,
            ledger_append=append,
        )
        receipt = runner.mine(
            PROFILE_FOUR_LANE_SHA256,
            header=b"bounded-test",
            target=(1 << 256) - 1,
            start_nonce=0,
            max_attempts=2,
            workers=1,
        )
        self.assertTrue(receipt.verified)
        self.assertTrue(receipt.metrics["thermal_admission"]["admitted"])
        self.assertEqual(receipt.metrics["thermal_control_scope"], "preflight_only")
        self.assertEqual(events[0][0], "mining.receipt")
        self.assertTrue(events[0][1]["thermal_admission"]["admitted"])

    def test_denial_is_recorded_when_ledger_is_configured(self):
        events = []

        def append(event_type, payload):
            events.append((event_type, payload))
            return {"record_hash": "b" * 64, "sequence": len(events)}

        runner = GovernedMiningEngine(
            lambda: PowerSample(101.0, "test-meter", time.monotonic()),
            max_power_watts=100.0,
            ledger_append=append,
        )
        with self.assertRaisesRegex(MiningEngineError, "thermal_admission_denied"):
            runner.mine(PROFILE_FOUR_LANE_SHA256, header=b"bounded-test",
                        target=(1 << 256) - 1, start_nonce=0, max_attempts=1)
        self.assertEqual(events[0][0], "mining.admission_denied")

    def test_sha256d_candidate_must_pass_end_of_block_bitflip_audit(self):
        runner = GovernedMiningEngine(
            lambda: PowerSample(35.0, "test-meter", time.monotonic(), 0.5),
            max_power_watts=100.0,
        )
        receipt = runner.mine(
            PROFILE_SHA256D_80,
            header=bytes(range(80)),
            target=(1 << 256) - 1,
            start_nonce=0,
            max_attempts=1,
            workers=1,
        )
        audit = receipt.metrics["sha256d_end_of_block_audit"]
        self.assertTrue(receipt.verified)
        self.assertTrue(audit["padding_layout_valid"])
        self.assertEqual(audit["input_bits_tested"], 640)
        self.assertEqual(audit["total_compression_blocks"], 3)
        self.assertEqual(audit["baseline_sha256d"], receipt.candidate["digest_hex"])


if __name__ == "__main__":
    unittest.main()
