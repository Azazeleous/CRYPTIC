import unittest

from src.mining.carrytrace import (
    MASK32, admit_affine_xor, admit_inverse, inverse32,
    synthesize_affine_xor_inverse, verify_inverse,
)


class CarryTraceAffineXorTests(unittest.TestCase):
    def setUp(self):
        self.params = {"a": 104729, "b": 0xA5A5A5A5, "k": 0x6A09E667}
        self.forward, self.inverse = synthesize_affine_xor_inverse(**self.params)
        self.samples = [0, 1, 104729, 0x7FFFFFFF, 0xFFFFFFFF]

    def test_reference_vectors(self):
        receipt = verify_inverse(self.forward, self.inverse, self.samples)
        self.assertTrue(receipt["passed"])
        self.assertEqual(
            [r["transformed"] for r in receipt["samples"]],
            [0xCFAC43C2, 0xCFAED8D9, 0x596F6C71, 0x4FADEAEB, 0xCFADEAEB],
        )

    def test_inverse_multiplier(self):
        self.assertEqual((104729 * inverse32(104729)) & MASK32, 1)

    def test_even_multiplier_rejected(self):
        with self.assertRaises(ValueError):
            synthesize_affine_xor_inverse(104728, 0, 0)

    def test_admission_all_four_gates(self):
        _, _, receipt = admit_affine_xor(**self.params, samples=self.samples)
        self.assertTrue(receipt["admitted"])
        self.assertEqual(receipt["status"], "ADMITTED")
        self.assertTrue(all(receipt[k] for k in ("B", "P", "D", "V")))

    def test_each_failed_gate_blocks(self):
        for gate in ("B", "P", "D", "V"):
            values = dict(B=True, P=True, D=True, V=True)
            values[gate] = False
            receipt = admit_inverse(**values)
            self.assertFalse(receipt["admitted"])
            self.assertNotEqual(receipt["status"], "ADMITTED")

    def test_empty_samples_do_not_verify(self):
        receipt = verify_inverse(self.forward, self.inverse, [])
        self.assertFalse(receipt["passed"])


    def test_unified_mining_receipt_attachment(self):
        from src.mining.unified_engine import MiningReceipt, UnifiedMiningEngine

        _, _, admission = admit_affine_xor(**self.params, samples=self.samples)
        base = MiningReceipt(
            schema="CRYPTIC-MINING-RECEIPT/1",
            profile_id="sha256d-80-v1",
            status="no_candidate",
            verified=True,
            attempts=1,
            elapsed_seconds=1.0,
            hashes_per_second=1.0,
            workers=1,
            candidate=None,
            verification={"valid": True},
            metrics={},
        )
        attached = UnifiedMiningEngine._attach_carrytrace(base, admission)
        self.assertTrue(attached.metrics["carrytrace_inverse_admission"]["admitted"])
        self.assertEqual(attached.metrics["carrytrace_inverse_admission"]["status"], "ADMITTED")


if __name__ == "__main__":
    unittest.main()
