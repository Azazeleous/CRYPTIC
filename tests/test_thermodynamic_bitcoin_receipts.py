import unittest

from src.mining.bitcoin_receipt import (
    BitcoinReceiptError, build_block_170_receipt, compact_to_target,
    serialize_header, verify_header,
)
from src.mining.thermodynamic_controller import (
    BellmanMiningAdapter, EmpiricalBellmanController, MiningResourceAction,
    TransitionSample,
)
from src.mining.unified_engine import UnifiedMiningEngine


class BitcoinReceiptTests(unittest.TestCase):
    def test_block_170_fixture_reconstructs_exact_sha256d_header(self):
        receipt = build_block_170_receipt()
        self.assertEqual(len(bytes.fromhex(receipt.header_hex)), 80)
        self.assertEqual(receipt.block_hash,
                         "00000000d1145790a8694403d4063f323d499e655c83426834d4ce2f8dd4a2ee")
        self.assertEqual(receipt.nonce, 1889418792)
        self.assertEqual(receipt.nonce_hex, "709e3e28")
        self.assertEqual(receipt.nonce_little_endian_hex, "283e9e70")
        self.assertTrue(receipt.target_valid)
        self.assertTrue(receipt.expected_hash_match)
        self.assertIn("not_bitcoin_core_rpc", receipt.verification)

    def test_header_tampering_is_detected(self):
        receipt = build_block_170_receipt()
        header = bytearray.fromhex(receipt.header_hex)
        header[0] ^= 1
        result = verify_header(bytes(header),
                               expected_hash=receipt.block_hash,
                               target=int(receipt.target_hex, 16))
        self.assertFalse(result["valid"])

    def test_compact_target_rejects_negative_zero_and_overflow(self):
        for bits in (0x1d80ffff, 0x01000000, 0x23000001):
            with self.subTest(bits=hex(bits)):
                with self.assertRaises(BitcoinReceiptError):
                    compact_to_target(bits)

    def test_header_serialization_is_exactly_80_bytes(self):
        header = serialize_header(
            1,
            "00" * 32,
            "11" * 32,
            123,
            0x1d00ffff,
            0x709e3e28,
        )
        self.assertEqual(len(header), 80)
        self.assertEqual(header[-4:].hex(), "283e9e70")


class BellmanControllerTests(unittest.TestCase):
    def setUp(self):
        samples = [
            TransitionSample("steady", "fast", "steady", 10.0, 5.0),
            TransitionSample("steady", "efficient", "steady", 8.0, 1.0),
        ]
        self.controller = EmpiricalBellmanController(
            samples, gamma=0.5, dissipation_price=1.0
        )

    def test_value_iteration_selects_best_discounted_net_utility(self):
        decision = self.controller.decide("steady")
        self.assertEqual(decision.action, "efficient")
        self.assertAlmostEqual(decision.q_value, 14.0)
        self.assertEqual(decision.sample_count, 1)
        self.assertEqual(len(decision.model_sha256), 64)

    def test_policy_changes_only_execution_resources_not_proof_header(self):
        engine = UnifiedMiningEngine()
        adapter = BellmanMiningAdapter(
            engine,
            self.controller,
            {
                "fast": MiningResourceAction(workers=1, chunk_size=16),
                "efficient": MiningResourceAction(workers=1, chunk_size=8),
            },
        )
        header = bytes(range(80))
        receipt = adapter.mine_sha256d(
            state="steady", header=header, target=(1 << 256) - 1,
            start_nonce=0, max_attempts=8,
        )
        self.assertTrue(receipt.verified)
        control = receipt.metrics["bellman_control"]
        self.assertEqual(control["action"], "efficient")
        self.assertEqual(control["selected_resources"]["chunk_size"], 8)
        self.assertTrue(control["proof_header_unchanged"])
        self.assertEqual(receipt.profile_id, "sha256d-80-v1")

    def test_bellman_adapter_routes_bitcoin_core_with_resources_only(self):
        class Engine:
            def mine_bitcoin_core(self, **request):
                self.request = request
                return {"status": "nonce_window_exhausted", "scan": {"attempts": 8}}

        engine = Engine()
        adapter = BellmanMiningAdapter(
            engine,
            self.controller,
            {
                "fast": MiningResourceAction(workers=2, chunk_size=16),
                "efficient": MiningResourceAction(workers=1, chunk_size=8),
            },
        )
        result = adapter.mine_bitcoin_core(
            state="steady", rpc=object(), payout_address="payout",
            max_attempts=8, workers=99, chunk_size=999,
        )
        self.assertEqual(engine.request["workers"], 1)
        self.assertEqual(engine.request["chunk_size"], 8)
        self.assertEqual(result["status"], "nonce_window_exhausted")
        self.assertTrue(result["bellman_control"]["proof_header_unchanged"])
        self.assertEqual(result["bellman_control"]["selected_resources"]["workers"], 1)

    def test_missing_empirical_samples_fail_closed(self):
        with self.assertRaises(ValueError):
            EmpiricalBellmanController([])

    def test_negative_dissipation_is_rejected(self):
        with self.assertRaises(ValueError):
            TransitionSample("s", "a", "s", 1.0, -0.1)


if __name__ == "__main__":
    unittest.main()
