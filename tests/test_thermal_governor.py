import time
import unittest

from src.mining.thermal_governor import PowerSample, ThermalGovernor, q_learning_update


class ThermalGovernorTests(unittest.TestCase):
    def test_over_limit_increases_multiplier_and_denies(self):
        governor = ThermalGovernor(100.0, dual_step_size=0.1)
        decision = governor.evaluate(PowerSample(120.0, "test-meter", time.monotonic()))
        self.assertFalse(decision.admitted)
        self.assertEqual(decision.reason, "power_ceiling_exceeded")
        self.assertAlmostEqual(decision.multiplier_after, 2.0)

    def test_under_limit_reduces_multiplier_toward_zero(self):
        governor = ThermalGovernor(100.0, dual_step_size=0.1, initial_multiplier=2.0)
        decision = governor.evaluate(PowerSample(80.0, "test-meter", time.monotonic()))
        self.assertTrue(decision.admitted)
        self.assertAlmostEqual(decision.multiplier_after, 0.0)

    def test_uncertainty_is_included_in_admission_bound(self):
        governor = ThermalGovernor(100.0)
        decision = governor.evaluate(PowerSample(95.0, "test-meter", time.monotonic(), 6.0))
        self.assertFalse(decision.admitted)
        self.assertEqual(decision.upper_bound_watts, 101.0)

    def test_stale_sample_fails_closed_without_multiplier_update(self):
        governor = ThermalGovernor(100.0, initial_multiplier=1.25, max_sample_age_seconds=1.0)
        decision = governor.evaluate(
            PowerSample(50.0, "test-meter", 10.0),
            now_monotonic=12.0,
        )
        self.assertFalse(decision.admitted)
        self.assertEqual(decision.reason, "stale_power_sample")
        self.assertEqual(governor.multiplier, 1.25)

    def test_q_learning_uses_net_thermodynamic_reward(self):
        value = q_learning_update(1.0, 10.0, 2.0, 0.5, 4.0, 0.5, 0.9)
        self.assertAlmostEqual(value, 6.8)

    def test_invalid_discount_rejected(self):
        with self.assertRaises(ValueError):
            q_learning_update(0, 1, 1, 1, 1, 0.5, 1.0)


if __name__ == "__main__":
    unittest.main()
