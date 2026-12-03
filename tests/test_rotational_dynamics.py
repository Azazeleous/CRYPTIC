import math
import unittest

from src.physics.rotational_dynamics import (
    critical_damping_coefficient, damping_ratio, damping_regime,
    undamped_natural_frequency, damped_natural_frequency,
)


class RotationalDynamicsTests(unittest.TestCase):
    def test_critical_point(self):
        ccrit = critical_damping_coefficient(12.0, 3.0)
        self.assertAlmostEqual(ccrit, 12.0)
        self.assertAlmostEqual(damping_ratio(ccrit, 12.0, 3.0), 1.0)
        self.assertEqual(damping_regime(ccrit, 12.0, 3.0), "critically_damped")

    def test_all_regimes(self):
        self.assertEqual(damping_regime(6.0, 12.0, 3.0), "underdamped")
        self.assertEqual(damping_regime(24.0, 12.0, 3.0), "overdamped")

    def test_frequencies(self):
        self.assertAlmostEqual(undamped_natural_frequency(12.0, 3.0), 2.0)
        self.assertAlmostEqual(damped_natural_frequency(6.0, 12.0, 3.0), math.sqrt(3.0))

    def test_invalid_inputs(self):
        invalid = [(-0.1, 1, 1), (-1, 1, 1), (1, 0, 1), (1, 1, 0),
                   (float("nan"), 1, 1), (1, float("inf"), 1)]
        for args in invalid:
            with self.subTest(args=args), self.assertRaises(ValueError):
                damping_ratio(*args)

    def test_no_oscillatory_frequency_at_or_above_critical(self):
        with self.assertRaises(ValueError):
            damped_natural_frequency(2.0, 1.0, 1.0)


if __name__ == "__main__":
    unittest.main()
