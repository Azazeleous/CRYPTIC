import unittest

from src.mining.energy_harvesting import (
    EnergyActionProfile,
    EnergyPolicyError,
    PerpetualEnergyScheduler,
    RFPowerTelemetry,
)
from src.mining.thermodynamic_controller import TransitionSample


class EnergyHarvestingTests(unittest.TestCase):
    def setUp(self):
        self.telemetry = RFPowerTelemetry(
            source_id="unit-fixture:rf-node-01",
            captured_at_ns=1_800_000_000_000_000_000,
            battery_energy_j=720.0,
            battery_capacity_j=1200.0,
            harvested_power_w=0.8,
            p_out_w=0.12,
            f_out_hz=915_000_000.0,
            queue_bytes=4096,
            channel_quality=0.8,
        )

    def test_rf_power_and_frequency_are_separate_measured_fields(self):
        self.assertEqual(self.telemetry.p_out_w, 0.12)
        self.assertEqual(self.telemetry.f_out_hz, 915_000_000.0)
        self.assertIn("battery=", self.telemetry.state_key())
        higher_harvest = RFPowerTelemetry("node", 2, 720, 1200, 0.9, 0.12, 915e6, 4096, 0.8)
        self.assertNotEqual(self.telemetry.state_key(), higher_harvest.state_key())

    def test_stationary_empirical_bellman_policy_selects_low_dissipation_action(self):
        state = self.telemetry.state_key()
        samples = [
            TransitionSample(state, "high_power", state, 10.0, 5.0),
            TransitionSample(state, "efficient", state, 8.0, 0.5),
        ]
        scheduler = PerpetualEnergyScheduler(
            samples,
            {
                "high_power": EnergyActionProfile(0.8, 4, 8 * 1024 * 1024),
                "efficient": EnergyActionProfile(0.2, 1, 1024 * 1024),
            },
            gamma=0.5,
            dissipation_price=1.0,
        )
        decision = scheduler.decide(self.telemetry)
        self.assertEqual(decision["action"], "efficient")
        self.assertEqual(decision["selected_profile"]["worker_count"], 1)
        self.assertEqual(decision["measured_telemetry"]["P_out_w"], 0.12)
        self.assertEqual(decision["measured_telemetry"]["f_out_hz"], 915_000_000.0)
        self.assertEqual(decision["control_boundary"], "advisory_profile_only_hardware_actuation_not_performed")

    def test_invalid_battery_and_frequency_telemetry_fail_closed(self):
        with self.assertRaises(EnergyPolicyError):
            RFPowerTelemetry("node", 1, 1300, 1200, 0.1, 0.1, 915e6, 0, 0.5)
        with self.assertRaises(EnergyPolicyError):
            RFPowerTelemetry("node", 1, 100, 1200, 0.1, 0.1, 0, 0, 0.5)

    def test_unknown_empirical_state_fails_closed(self):
        samples = [TransitionSample("battery=1|queue=0|channel=0", "sleep", "battery=1|queue=0|channel=0", 1.0, 0.0)]
        scheduler = PerpetualEnergyScheduler(samples, {"sleep": EnergyActionProfile(0.0, 1, 4096)})
        with self.assertRaises(ValueError):
            scheduler.decide(self.telemetry)

    def test_missing_action_profile_is_rejected(self):
        state = self.telemetry.state_key()
        samples = [TransitionSample(state, "sleep", state, 1.0, 0.0)]
        with self.assertRaises(EnergyPolicyError):
            PerpetualEnergyScheduler(samples, {})


if __name__ == "__main__":
    unittest.main()