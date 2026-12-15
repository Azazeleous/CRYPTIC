import math
import unittest
from src.oracle.kw_phase import KWPhaseOracle, prime_basis

class KWPhaseOracleTests(unittest.TestCase):
    def test_prime_basis(self):
        self.assertEqual(prime_basis(4), (2, 3, 5, 7))
    def test_unwrapped_phase_is_authoritative(self):
        oracle = KWPhaseOracle(3)
        a, b = oracle.at(1e6), oracle.at(1e6 + 1)
        self.assertTrue(all(y > x for x, y in zip(a.theta, b.theta)))
    def test_wrapped_phase_is_bounded(self):
        p = KWPhaseOracle(5).at(1e9)
        self.assertTrue(all(0 <= x < 2 * math.pi for x in p.wrapped))
    def test_replay_is_deterministic(self):
        oracle = KWPhaseOracle(4, (0.1, 0.2, 0.3, 0.4))
        self.assertEqual(oracle.at(12.5), oracle.at(12.5))
    def test_invalid_values_rejected(self):
        with self.assertRaises(ValueError): prime_basis(0)
        with self.assertRaises(ValueError): KWPhaseOracle(2).at(float("nan"))

if __name__ == "__main__":
    unittest.main()
