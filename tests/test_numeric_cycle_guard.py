import math
import unittest

from src.physics.numeric_guard import (
    NumericCycleMonitor,
    NumericStateError,
    require_finite_state,
)


class NumericCycleGuardTests(unittest.TestCase):
    def test_nonfinite_state_fails_closed(self):
        with self.assertRaisesRegex(
            NumericStateError, "non_finite_solver_state"
        ):
            require_finite_state(
                {"H": math.nan, "L": 1.0, "F_helm": math.inf}
            )

    def test_observed_reset_pattern_and_nan_quarantine(self):
        monitor = NumericCycleMonitor(
            cycle_length=400,
            reset_phase=1,
        )
        first = monitor.observe(
            200,
            0,
            {
                "H": math.nan,
                "L": math.nan,
                "F_helm": math.nan,
                "Re": 4.54,
                "Quake": 0.0,
            },
        )
        monitor.observe(
            400,
            0,
            {
                "H": math.nan,
                "L": math.nan,
                "F_helm": math.nan,
                "Re": 4.54,
                "Quake": 0.0,
            },
        )
        reset = monitor.observe(
            401,
            1,
            {
                "H": math.nan,
                "L": math.nan,
                "F_helm": math.nan,
                "Re": 2.28e5,
                "Quake": 0.0,
            },
        )

        self.assertEqual(first.health, "RED")
        self.assertTrue(reset.expected_reset_boundary)
        self.assertEqual(reset.reset_delta, 1)
        self.assertFalse(reset.unexpected_reset)
        self.assertTrue(reset.reynolds_spike)
        self.assertEqual(reset.health, "RED")
        self.assertEqual(
            reset.nonfinite_fields,
            ("F_helm", "H", "L"),
        )

    def test_unexpected_reset_is_red(self):
        monitor = NumericCycleMonitor()
        monitor.observe(
            200, 0, {"H": 1.0, "L": 2.0, "F_helm": 3.0, "Re": 4.54}
        )
        result = monitor.observe(
            250, 1, {"H": 1.0, "L": 2.0, "F_helm": 3.0, "Re": 4.54}
        )
        self.assertTrue(result.unexpected_reset)
        self.assertEqual(result.health, "RED")

    def test_finite_reynolds_spike_is_yellow(self):
        monitor = NumericCycleMonitor()
        monitor.observe(
            200, 0, {"H": 1.0, "L": 2.0, "F_helm": 3.0, "Re": 4.54}
        )
        result = monitor.observe(
            201, 0, {"H": 1.0, "L": 2.0, "F_helm": 3.0, "Re": 2.28e5}
        )
        self.assertTrue(result.reynolds_spike)
        self.assertEqual(result.health, "YELLOW")

    def test_computation_counter_must_increase(self):
        monitor = NumericCycleMonitor()
        values = {"H": 1.0, "L": 2.0, "F_helm": 3.0, "Re": 4.54}
        monitor.observe(200, 0, values)
        with self.assertRaisesRegex(
            NumericStateError, "strictly_increasing"
        ):
            monitor.observe(200, 0, values)


if __name__ == "__main__":
    unittest.main()
